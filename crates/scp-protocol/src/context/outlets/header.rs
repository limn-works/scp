//! The outlet registration header (SCP-OUT-040, spec §5.4.1 "Header and V3").
//!
//! An [`OutletRegistrationHeader`] carries every term of the V3 preimage with
//! each hash already computed, and `cost` as the bytes `cost_hash` hashes, so
//! a receiver computes the V3 digest from the header alone. It is what an
//! outlet leaf and a `RegisterOutlet` action carry (§5.4).
//!
//! The wire form is the 15-element `MessagePack` array
//! `[outlet_id, kind_byte, reads_context, declared_capabilities, name,
//! description_hash, operator_did, schema_hash, implementation_hash,
//! test_vectors_hash, cost, catalog_hash, registered_at, key_state_head,
//! signature_digest]`, each element in its shortest form. `signature_digest`
//! is SHA-256 of the registration body's 4,732-byte signature field, so the
//! header names the signature without carrying it, and a member verifies
//! the signature on the body (§5.4). [`OutletRegistrationHeader::decode`]
//! refuses any other bytes: it re-encodes what it read and compares, so two
//! byte strings never decode to one header.

use sha2::{Digest, Sha256};

use scp_did::DID;

use super::hash::{
    OutletContext, V3Terms, capabilities_hash, catalog_hash, cost_hash, cost_messagepack,
    description_hash, schema_hash, test_vectors_hash, v3_preimage_from_hashes, write_array_len,
    write_bin, write_nil, write_str, write_uint,
};
use super::policy::OutletField;
use super::registration::{
    ContextReadAreas, OutletRegistration, OutletRegistrationTerms, RegistrationError, check_carried,
};
use super::registry::OutletCost;
use super::{MAX_OUTLET_COST_BYTES, OutletId, OutletKind};
use crate::economy::types::{Amount, CurrencyCode};

/// One element of the header array, named for [`OutletHeaderError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutletHeaderField {
    /// Element 0, `outlet_id`.
    OutletId,
    /// Element 1, `kind_byte`.
    Kind,
    /// Element 2, `reads_context`.
    ReadsContext,
    /// Element 3, `declared_capabilities`.
    DeclaredCapabilities,
    /// Element 4, `name`.
    Name,
    /// Element 5, `description_hash`.
    DescriptionHash,
    /// Element 6, `operator_did`.
    OperatorDid,
    /// Element 7, `schema_hash`.
    SchemaHash,
    /// Element 8, `implementation_hash`.
    ImplementationHash,
    /// Element 9, `test_vectors_hash`.
    TestVectorsHash,
    /// Element 10, `cost`.
    Cost,
    /// Element 11, `catalog_hash`.
    CatalogHash,
    /// Element 12, `registered_at`.
    RegisteredAt,
    /// Element 13, `key_state_head`.
    KeyStateHead,
    /// Element 14, `signature_digest`.
    SignatureDigest,
}

/// Why bytes are not an outlet registration header (§5.4.1).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutletHeaderError {
    /// The bytes do not open with an array of 15 elements.
    #[error("a header is a 15-element MessagePack array")]
    Shape,
    /// An element is not of the type §5.4.1 gives it, or ends early.
    #[error("header element {0:?} is malformed")]
    Field(OutletHeaderField),
    /// A hash, `key_state_head` or `signature_digest` has another length.
    #[error("header element {field:?} holds {actual} bytes, not {expected}")]
    Length {
        /// The element.
        field: OutletHeaderField,
        /// The length read.
        actual: usize,
        /// The length §5.4.1 fixes.
        expected: usize,
    },
    /// `kind_byte` is neither 0 (Query) nor 1 (Action).
    #[error("kind_byte {0} names no outlet kind")]
    Kind(u64),
    /// A term breaks a bound of §5.4.1 or §5.4.2 that the header carries:
    /// `outlet_id`'s grammar, `name`'s length, `reads_context`'s bits, the
    /// declared capabilities' order, names and size, or the Query cost floor.
    #[error("header terms are invalid: {0}")]
    Terms(#[from] RegistrationError),
    /// `cost` exceeds [`MAX_OUTLET_COST_BYTES`] (§9.18.A). A `cost` that is
    /// not the `[amount, currency, payee, cost_formula]` array is
    /// [`Self::Field`] of [`OutletHeaderField::Cost`].
    #[error("header cost holds {actual} bytes (max {max})", max = MAX_OUTLET_COST_BYTES)]
    CostTooLarge {
        /// The length read.
        actual: usize,
    },
    /// The bytes are not exactly a header in its shortest form: another
    /// array length, bytes after the array or inside `cost`, or a longer
    /// encoding of some element.
    #[error("the bytes are not a header in the shortest MessagePack form")]
    NonCanonical,
}

/// An outlet registration header (§5.4.1): the V3 terms with each hash
/// computed, the operator's `key_state_head`, and SHA-256 of the body's
/// signature field.
///
/// [`OutletRegistration::header`] and [`Self::decode`] build it, so every
/// field it carries whole meets the bounds the registration body meets
/// (`registration::check_carried`): `outlet_id`'s grammar, `name`'s length,
/// `reads_context`'s bits, `declared_capabilities`' rules, `cost` at most
/// [`MAX_OUTLET_COST_BYTES`], and the Query cost floor. The header carries no
/// signature: a member verifies the registration body's and accepts that body
/// only when its header equals this one, `signature_digest` included (§5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutletRegistrationHeader {
    outlet_id: OutletId,
    kind: OutletKind,
    reads_context: ContextReadAreas,
    declared_capabilities: Vec<String>,
    name: String,
    description_hash: [u8; 32],
    operator_did: DID,
    schema_hash: [u8; 32],
    implementation_hash: [u8; 32],
    test_vectors_hash: [u8; 32],
    cost: Option<OutletCost>,
    catalog_hash: [u8; 32],
    registered_at: u64,
    key_state_head: [u8; 32],
    signature_digest: [u8; 32],
}

impl OutletRegistration {
    /// The header of this registration (§5.4.1): each term hashed as the
    /// preimage hashes it, `cost` as its `MessagePack` bytes, the
    /// registration's `key_state_head`, and SHA-256 of its 4,732-byte
    /// signature field as `signature_digest`.
    #[must_use]
    pub fn header(&self) -> OutletRegistrationHeader {
        OutletRegistrationHeader::of_terms(
            self.terms(),
            *self.key_state_head(),
            Sha256::digest(self.signature().as_bytes()).into(),
        )
    }
}

impl OutletRegistrationHeader {
    /// The header of `terms` at `key_state_head` with `signature_digest`.
    pub(super) fn of_terms(
        terms: &OutletRegistrationTerms,
        key_state_head: [u8; 32],
        signature_digest: [u8; 32],
    ) -> Self {
        Self {
            outlet_id: terms.outlet_id.clone(),
            kind: terms.kind,
            reads_context: terms.reads_context,
            declared_capabilities: terms.declared_capabilities.clone(),
            name: terms.name.clone(),
            description_hash: description_hash(&terms.description),
            operator_did: terms.operator_did.clone(),
            schema_hash: schema_hash(&terms.schema),
            implementation_hash: terms.implementation_hash,
            test_vectors_hash: test_vectors_hash(&terms.test_vectors),
            cost: terms.cost.clone(),
            catalog_hash: catalog_hash(&terms.message_catalog),
            registered_at: terms.registered_at,
            key_state_head,
            signature_digest,
        }
    }

    /// Decodes a header from exactly its §5.4.1 bytes.
    ///
    /// # Errors
    ///
    /// [`OutletHeaderError`] names the first element that is malformed, a
    /// bound it breaks, bytes after the array, or a form other than the
    /// shortest.
    pub fn decode(bytes: &[u8]) -> Result<Self, OutletHeaderError> {
        let mut rd = bytes;
        // Another array length, like bytes after the array or inside
        // `cost`, fails the re-encoding comparison below as `NonCanonical`.
        rmp::decode::read_array_len(&mut rd).map_err(|_| OutletHeaderError::Shape)?;
        let outlet_id = read_string(&mut rd, OutletHeaderField::OutletId)?;
        let kind = match read_uint(&mut rd, OutletHeaderField::Kind)? {
            0 => OutletKind::Query,
            1 => OutletKind::Action,
            other => return Err(OutletHeaderError::Kind(other)),
        };
        let reads_context = u8::try_from(read_uint(&mut rd, OutletHeaderField::ReadsContext)?)
            .map_err(|_| OutletHeaderError::Field(OutletHeaderField::ReadsContext))
            .and_then(|bits| Ok(ContextReadAreas::from_bits(bits)?))?;
        let declared_capabilities = read_strings(&mut rd)?;
        let name = read_string(&mut rd, OutletHeaderField::Name)?;
        let description_hash = read_hash(&mut rd, OutletHeaderField::DescriptionHash)?;
        let operator_did = DID::from(read_string(&mut rd, OutletHeaderField::OperatorDid)?);
        let schema_hash = read_hash(&mut rd, OutletHeaderField::SchemaHash)?;
        let implementation_hash = read_hash(&mut rd, OutletHeaderField::ImplementationHash)?;
        let test_vectors_hash = read_hash(&mut rd, OutletHeaderField::TestVectorsHash)?;
        let cost = if let Some((&NIL_MARKER, rest)) = rd.split_first() {
            rd = rest;
            None
        } else {
            let cost = read_bin(&mut rd, OutletHeaderField::Cost)?;
            if cost.len() > MAX_OUTLET_COST_BYTES {
                return Err(OutletHeaderError::CostTooLarge { actual: cost.len() });
            }
            Some(read_cost(cost)?)
        };
        let catalog_hash = read_hash(&mut rd, OutletHeaderField::CatalogHash)?;
        let registered_at = read_uint(&mut rd, OutletHeaderField::RegisteredAt)?;
        let key_state_head = read_hash(&mut rd, OutletHeaderField::KeyStateHead)?;
        let signature_digest = read_hash(&mut rd, OutletHeaderField::SignatureDigest)?;
        check_carried(
            &outlet_id,
            kind,
            &declared_capabilities,
            &name,
            cost.as_ref(),
        )?;
        let header = Self {
            outlet_id,
            kind,
            reads_context,
            declared_capabilities,
            name,
            description_hash,
            operator_did,
            schema_hash,
            implementation_hash,
            test_vectors_hash,
            cost,
            catalog_hash,
            registered_at,
            key_state_head,
            signature_digest,
        };
        if header.encode() != bytes {
            return Err(OutletHeaderError::NonCanonical);
        }
        Ok(header)
    }

    /// The header's §5.4.1 bytes, each element in its shortest form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        write_array_len(&mut buf, 15);
        write_str(&mut buf, &self.outlet_id);
        write_uint(&mut buf, u64::from(self.kind.canonical_byte()));
        write_uint(&mut buf, u64::from(self.reads_context.bits()));
        write_array_len(&mut buf, self.declared_capabilities.len());
        for capability in &self.declared_capabilities {
            write_str(&mut buf, capability);
        }
        write_str(&mut buf, &self.name);
        write_bin(&mut buf, &self.description_hash);
        write_str(&mut buf, &self.operator_did.0);
        write_bin(&mut buf, &self.schema_hash);
        write_bin(&mut buf, &self.implementation_hash);
        write_bin(&mut buf, &self.test_vectors_hash);
        match &self.cost {
            Some(cost) => write_bin(&mut buf, &cost_messagepack(cost)),
            None => write_nil(&mut buf),
        }
        write_bin(&mut buf, &self.catalog_hash);
        write_uint(&mut buf, self.registered_at);
        write_bin(&mut buf, &self.key_state_head);
        write_bin(&mut buf, &self.signature_digest);
        buf
    }

    /// The header's bytes with `signature_digest` replaced by 32 zero bytes:
    /// the bytes whose lowercase hexadecimal is this header's entry in `c_0`,
    /// the genesis `ContextParams` a genesis outlet's context term commits
    /// (§5.4.1, "Signature scope"; [`OutletContext::Genesis`]).
    #[must_use]
    pub fn encode_with_zeroed_signature_digest(&self) -> Vec<u8> {
        Self {
            signature_digest: [0; 32],
            ..self.clone()
        }
        .encode()
    }

    /// The V3 preimage the operator signed, built from the header and the
    /// receiver's `context` (§5.4.1): the message the operator's `#active`
    /// key signs whole (`09-security-model.md` §9.5).
    #[must_use]
    pub fn preimage(&self, context: &OutletContext) -> Vec<u8> {
        v3_preimage_from_hashes(&self.v3_terms(context))
    }

    /// The V3 digest the operator signed, computed from the header and the
    /// receiver's `context` (§5.4.1): it equals [`OutletRegistration::digest`]
    /// of the registration the header came from, under the same context.
    #[must_use]
    pub fn digest(&self, context: &OutletContext) -> [u8; 32] {
        Sha256::digest(self.preimage(context)).into()
    }

    /// The V3 terms of the header under `context`'s term.
    fn v3_terms(&self, context: &OutletContext) -> V3Terms<'_> {
        V3Terms {
            context_term: context.term(),
            outlet_id: self.outlet_id.as_bytes(),
            kind_byte: self.kind.canonical_byte(),
            reads_context_byte: self.reads_context.bits(),
            capabilities_hash: capabilities_hash(&self.declared_capabilities),
            name: self.name.as_bytes(),
            description_hash: self.description_hash,
            operator_did: self.operator_did.0.as_bytes(),
            schema_hash: self.schema_hash,
            implementation_hash: self.implementation_hash,
            test_vectors_hash: self.test_vectors_hash,
            cost_hash: cost_hash(self.cost.as_ref()),
            catalog_hash: self.catalog_hash,
            registered_at: self.registered_at,
            key_state_head: self.key_state_head,
        }
    }

    /// Whether `field`'s term of the V3 preimage differs between this
    /// header and `other` (§5.4, what an Update changes).
    pub(crate) fn term_differs(&self, other: &Self, field: OutletField) -> bool {
        match field {
            OutletField::Kind => self.kind != other.kind,
            OutletField::ReadsContext => self.reads_context != other.reads_context,
            OutletField::DeclaredCapabilities => {
                self.declared_capabilities != other.declared_capabilities
            }
            OutletField::Name => self.name != other.name,
            OutletField::Description => self.description_hash != other.description_hash,
            OutletField::Operator => self.operator_did != other.operator_did,
            OutletField::Schema => self.schema_hash != other.schema_hash,
            OutletField::Implementation => self.implementation_hash != other.implementation_hash,
            OutletField::TestVectors => self.test_vectors_hash != other.test_vectors_hash,
            OutletField::Cost => self.cost != other.cost,
            OutletField::Catalog => self.catalog_hash != other.catalog_hash,
        }
    }

    /// `outlet_id`.
    #[must_use]
    pub fn outlet_id(&self) -> &str {
        &self.outlet_id
    }

    /// The outlet's kind.
    #[must_use]
    pub const fn kind(&self) -> OutletKind {
        self.kind
    }

    /// The areas of context content the outlet reads.
    #[must_use]
    pub const fn reads_context(&self) -> ContextReadAreas {
        self.reads_context
    }

    /// The capabilities the outlet declares, ascending by UTF-8 bytes.
    #[must_use]
    pub fn declared_capabilities(&self) -> &[String] {
        &self.declared_capabilities
    }

    /// The outlet's display name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The operator's DID text.
    #[must_use]
    pub const fn operator_did(&self) -> &DID {
        &self.operator_did
    }

    /// The outlet's cost, absent for a free outlet. The header carries it
    /// as the bytes `hash::cost_messagepack` writes.
    #[must_use]
    pub const fn cost(&self) -> Option<&OutletCost> {
        self.cost.as_ref()
    }

    /// When the operator registered the outlet, in seconds since the epoch.
    #[must_use]
    pub const fn registered_at(&self) -> u64 {
        self.registered_at
    }

    /// The operator's key-state position when it signed (§9.7.1).
    #[must_use]
    pub const fn key_state_head(&self) -> &[u8; 32] {
        &self.key_state_head
    }

    /// SHA-256 of the registration body's 4,732-byte signature field
    /// (§5.4.1).
    #[must_use]
    pub const fn signature_digest(&self) -> &[u8; 32] {
        &self.signature_digest
    }
}

/// A header's JSON form is the lowercase hexadecimal of its §5.4.1 bytes,
/// the form an `outlets` entry of `ContextParams` takes (spec 05
/// §5.12.3.5).
impl serde::Serialize for OutletRegistrationHeader {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.encode()))
    }
}

/// Decodes the JSON form [`OutletRegistrationHeader`]'s `Serialize` writes,
/// refusing uppercase hexadecimal and any bytes [`Self::decode`] refuses.
impl<'de> serde::Deserialize<'de> for OutletRegistrationHeader {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(serde::de::Error::custom(
                "an outlet header's hexadecimal is lowercase",
            ));
        }
        let bytes = hex::decode(&text).map_err(serde::de::Error::custom)?;
        Self::decode(&bytes).map_err(serde::de::Error::custom)
    }
}

/// The `MessagePack` nil marker, the absent `cost`.
const NIL_MARKER: u8 = 0xc0;

/// Takes `len` bytes off the front of `rd`.
fn take<'a>(
    rd: &mut &'a [u8],
    len: u32,
    field: OutletHeaderField,
) -> Result<&'a [u8], OutletHeaderError> {
    let len = usize::try_from(len).map_err(|_| OutletHeaderError::Field(field))?;
    if rd.len() < len {
        return Err(OutletHeaderError::Field(field));
    }
    let (taken, rest) = rd.split_at(len);
    *rd = rest;
    Ok(taken)
}

fn read_string(rd: &mut &[u8], field: OutletHeaderField) -> Result<String, OutletHeaderError> {
    let len = rmp::decode::read_str_len(rd).map_err(|_| OutletHeaderError::Field(field))?;
    let bytes = take(rd, len, field)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| OutletHeaderError::Field(field))
}

fn read_strings(rd: &mut &[u8]) -> Result<Vec<String>, OutletHeaderError> {
    let field = OutletHeaderField::DeclaredCapabilities;
    let len = rmp::decode::read_array_len(rd).map_err(|_| OutletHeaderError::Field(field))?;
    // Collecting into a `Result` reserves nothing up front, so a count above
    // the bytes left fails at the first string it cannot read.
    (0..len).map(|_| read_string(rd, field)).collect()
}

/// Reads the bytes a header's `cost` carries as the cost §5.4.1 writes:
/// `[amount, currency, payee, cost_formula]`, `currency` a `bin 8` of a
/// valid code and an absent `cost_formula` nil. Any other shape is malformed;
/// bytes left over, or a longer form than the shortest, are caught when the
/// whole header is re-encoded.
fn read_cost(mut rd: &[u8]) -> Result<OutletCost, OutletHeaderError> {
    let field = OutletHeaderField::Cost;
    let malformed = OutletHeaderError::Field(field);
    if rmp::decode::read_array_len(&mut rd).map_err(|_| malformed.clone())? != 4 {
        return Err(malformed);
    }
    let amount = Amount(read_uint(&mut rd, field)?);
    let currency = CurrencyCode::from_padded(read_fixed::<4>(&mut rd, field)?)
        .map_err(|_| malformed.clone())?;
    let payee = DID::from(read_string(&mut rd, field)?);
    let cost_formula = if rd.first() == Some(&NIL_MARKER) {
        None
    } else {
        Some(read_string(&mut rd, field)?)
    };
    Ok(OutletCost {
        amount,
        currency,
        payee,
        cost_formula,
    })
}

fn read_uint(rd: &mut &[u8], field: OutletHeaderField) -> Result<u64, OutletHeaderError> {
    rmp::decode::read_int(rd).map_err(|_| OutletHeaderError::Field(field))
}

fn read_bin<'a>(
    rd: &mut &'a [u8],
    field: OutletHeaderField,
) -> Result<&'a [u8], OutletHeaderError> {
    let len = rmp::decode::read_bin_len(rd).map_err(|_| OutletHeaderError::Field(field))?;
    take(rd, len, field)
}

fn read_fixed<const N: usize>(
    rd: &mut &[u8],
    field: OutletHeaderField,
) -> Result<[u8; N], OutletHeaderError> {
    let bytes = read_bin(rd, field)?;
    <[u8; N]>::try_from(bytes).map_err(|_| OutletHeaderError::Length {
        field,
        actual: bytes.len(),
        expected: N,
    })
}

fn read_hash(rd: &mut &[u8], field: OutletHeaderField) -> Result<[u8; 32], OutletHeaderError> {
    read_fixed::<32>(rd, field)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use scp_crypto::SignatureContext;
    use scp_crypto::composite::{CompositeSigningKey, verify};
    use scp_crypto::seed::CompositeSeed;
    use zeroize::Zeroizing;

    use super::*;
    use crate::context::outlets::HeldGenesisOutletTerm;
    use crate::context::outlets::message_catalog::MessageTemplate;
    use crate::context::outlets::registry::{OutletCost, OutletSchema};
    use crate::context::outlets::{OutletRegistrationTerms, UnsignedOutletRegistration};
    use crate::context::submission::HeldGenesis;
    use crate::context::test_fixtures::vector_101_genesis_hash;
    use crate::crypto::forgeries::sign_active;
    use crate::economy::types::{Amount, CurrencyCode};
    use crate::test_kel::{TestResult, incept, key};

    /// Vector 101's `set_digest`, which Vector 111's genesis term reads.
    const VECTOR_101_SET_DIGEST: &str =
        "0478b4ae56341b01a2b401bafb14d7272749104e4f3541a16f4751cc28fd4130";

    /// Vector 111's `rest_digest_0`: `rest_digest` over `c_0`, the genesis
    /// `ContextParams` with the outlet's signature zeroed.
    const VECTOR_111_REST_DIGEST_0: &str =
        "1ae3ca9865052c0ac84fc8673c1ccf677ccbf7c1de6d6236876b123aab7200a0";

    /// The `rest_digest_0` of Vector 111's sibling record, whose `outlets`
    /// list adds `kat-outlet-sibling`.
    const VECTOR_111_SIBLING_REST_DIGEST_0: &str =
        "18822c509aa1c211d93d22f726eadf3fe74d747efa41c2eab03bc40242d78598";

    fn hash32(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    /// Vector 101's genesis outlet context with `rest_digest_0`.
    fn genesis_context(rest_digest_0: &str) -> OutletContext {
        OutletContext::Genesis(HeldGenesisOutletTerm::for_testing(
            hash32(VECTOR_101_SET_DIGEST),
            hash32(rest_digest_0),
        ))
    }

    /// A context after genesis, for the headers these tests sign.
    const COMMITTED: OutletContext = OutletContext::Committed(HeldGenesis::for_testing([0x42; 32]));

    /// Vector 111's genesis outlet header (`25-test-vectors.md`, "Vector 111:
    /// the founding region") through element 13, `key_state_head`: the 14
    /// terms PQ-014 leaves as they are. Element 14 is now `signature_digest`,
    /// so the vector's full header bytes change with its signature.
    const VECTOR_111_TERMS: [&str; 7] = [
        "9faa6b61742d6f75746c6574000190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d36b9b3255a248",
        "e5daef9b98eacd3165fd9a87d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b",
        "77357337327568726e6a746d616f74357335656f6971c420eb5636a040c9238c5cbe265793ee6ef75072f37e95db0188",
        "f8b30b9adde7bf2ec42038a09a6a8f4f8ee81afb5caabc21e2767ce86e317b64b31cd91ca00259c988b8c4209e076cea",
        "f246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdc0c4209e076ceaf246b6003d9c2680a2b4cf0bff",
        "d069805902b0b5edeebf49039fe4bdce6553f100c4209ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d504",
        "18c4012d6db1",
    ];

    /// Vector 111's `c_0` entry: its terms with a zero `signature_digest`
    /// (§5.4.1, "Signature scope"), which no signature changes.
    fn vector_111_header() -> Vec<u8> {
        let mut bytes = hex::decode(VECTOR_111_TERMS.concat()).unwrap();
        bytes.extend_from_slice(&[0xc4, 0x20]);
        bytes.extend_from_slice(&[0; 32]);
        bytes
    }

    /// The composite key of the §25.2 reference seed, Vector 111's admin
    /// operator's `#active` (`09-security-model.md` §9.5, "Keys from seeds").
    fn reference_key() -> TestResult<CompositeSigningKey> {
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")?
                .try_into()
                .map_err(|_| "a seed is 32 bytes")?;
        Ok(CompositeSeed::from_bytes(&Zeroizing::new(seed))?.signing_key()?)
    }

    /// Whether `signature` is `key`'s `#active` signature over the header's
    /// preimage under `context`.
    fn verifies_under(
        key: &CompositeSigningKey,
        header: &OutletRegistrationHeader,
        context: &OutletContext,
        signature: &scp_crypto::signature_field::ScpSignature,
    ) -> bool {
        verify(
            &key.public_key(),
            &header.preimage(context),
            SignatureContext::Active,
            signature.signature(),
        )
        .is_ok()
    }

    fn sha(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    #[test]
    fn vector_111s_header_decodes_to_the_terms_spec_25_names() {
        let header = OutletRegistrationHeader::decode(&vector_111_header()).unwrap();
        assert_eq!(header.outlet_id(), "kat-outlet");
        assert_eq!(header.kind(), OutletKind::Query);
        assert_eq!(header.reads_context(), ContextReadAreas::MESSAGES);
        assert_eq!(header.declared_capabilities(), [] as [String; 0]);
        assert_eq!(header.name(), "KAT outlet");
        assert_eq!(header.description_hash, sha(b"KAT outlet description"));
        assert_eq!(
            header.operator_did().0,
            "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"
        );
        assert_eq!(header.schema_hash, sha(b"SCP test vector outlet schema"));
        assert_eq!(
            header.implementation_hash,
            sha(b"SCP test vector outlet implementation")
        );
        assert_eq!(header.test_vectors_hash, sha(&[0x90]));
        assert_eq!(header.cost(), None);
        assert_eq!(header.catalog_hash, sha(&[0x90]));
        assert_eq!(header.registered_at(), 1_700_000_000);
        assert_eq!(
            hex::encode(header.key_state_head()),
            "9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1"
        );
    }

    #[test]
    fn vector_111s_header_re_encodes_byte_for_byte() {
        let bytes = vector_111_header();
        assert_eq!(
            OutletRegistrationHeader::decode(&bytes).unwrap().encode(),
            bytes
        );
    }

    /// Spec 25 Vector 111 derives the genesis outlet's term from Vector 101's
    /// `set_digest` and its own `rest_digest_0`, and the header's digest
    /// under that term.
    #[test]
    fn vector_111s_genesis_term_and_digest_are_the_ones_spec_25_derives() {
        let header = OutletRegistrationHeader::decode(&vector_111_header()).unwrap();
        let genesis = genesis_context(VECTOR_111_REST_DIGEST_0);
        assert_eq!(
            hex::encode(genesis.term()),
            "590269d8364d67a796b54d20c6a46ad07afb8d0442336b0f175dffe1fba5c681"
        );
        assert_eq!(
            hex::encode(header.digest(&genesis)),
            "838482363007d3e909735b67c5f42d27e1f6a72ed2c2a163f6364ae7b4b19f80"
        );
    }

    /// The admin operator's signature over Vector 111's preimage under its
    /// genesis term verifies, and its two refusals hold: under Vector 101's
    /// `genesis_hash`, the term of a header a Commit after genesis carries,
    /// and under the term of the sibling record whose `outlets` list alone
    /// differs. Another key's signature verifies under none.
    #[test]
    fn vector_111s_signature_verifies_under_its_genesis_term_and_no_other() -> TestResult {
        let header = OutletRegistrationHeader::decode(&vector_111_header())?;
        let admin = reference_key()?;
        let genesis = genesis_context(VECTOR_111_REST_DIGEST_0);
        let signature = sign_active(&admin, &header.preimage(&genesis))?;
        assert!(verifies_under(&admin, &header, &genesis, &signature));
        assert!(!verifies_under(&key(1)?, &header, &genesis, &signature));
        let committed =
            OutletContext::Committed(HeldGenesis::for_testing(vector_101_genesis_hash()?));
        assert_eq!(
            hex::encode(header.digest(&committed)),
            "011b533b7cd089baa1be46b21f95809e7ce143c1d53e67e8fb12e45b25334e6a"
        );
        assert!(!verifies_under(&admin, &header, &committed, &signature));
        let sibling = genesis_context(VECTOR_111_SIBLING_REST_DIGEST_0);
        assert_eq!(
            hex::encode(sibling.term()),
            "39391d04bc41ac5743237548d11582aad330e3044d015e18f449a2eb8341cb43"
        );
        assert_eq!(
            hex::encode(header.digest(&sibling)),
            "682166f1bf7aec97241a1722b50377b5945fb994a39e4e0618c732b70e81709a"
        );
        assert!(!verifies_under(&admin, &header, &sibling, &signature));
        Ok(())
    }

    /// The header's digest is SHA-256 of its preimage, the message signed
    /// whole (§9.5).
    #[test]
    fn the_header_digest_is_the_sha256_of_its_preimage() -> TestResult {
        let header = OutletRegistrationHeader::decode(&vector_111_header())?;
        let genesis = genesis_context(VECTOR_111_REST_DIGEST_0);
        assert_eq!(header.digest(&genesis), sha(&header.preimage(&genesis)));
        Ok(())
    }

    /// The zeroed encoding is the header's bytes with `signature_digest`'s
    /// 32 bytes, the last 64 hexadecimal characters of a `c_0` entry, zeroed.
    #[test]
    fn the_zeroed_encoding_zeroes_the_signature_digest_and_nothing_else() -> TestResult {
        let header = signed_registration(None)?.header();
        let bytes = header.encode();
        let zeroed = header.encode_with_zeroed_signature_digest();
        let cut = bytes.len() - 32;
        assert_eq!(zeroed.len(), bytes.len());
        assert_eq!(zeroed[..cut], bytes[..cut]);
        assert_eq!(zeroed[cut..], [0; 32]);
        assert_ne!(bytes[cut..], [0; 32]);
        assert_eq!(header.encode(), bytes);
        Ok(())
    }

    fn signed_registration(cost: Option<OutletCost>) -> TestResult<OutletRegistration> {
        let op = incept(0x31, 1, 0x33)?;
        let unsigned = UnsignedOutletRegistration::new(
            OutletRegistrationTerms {
                outlet_id: OutletId::from("search"),
                kind: OutletKind::Action,
                reads_context: ContextReadAreas::MESSAGES.union(ContextReadAreas::EVENT_LOG),
                declared_capabilities: vec!["messages:read".to_owned()],
                name: "Search".to_owned(),
                description: "Searches the web.".to_owned(),
                operator_did: DID::from(op.identifier.to_string()),
                schema: OutletSchema::new(
                    serde_json::json!({"type": "object"}),
                    serde_json::json!({"type": "object"}),
                ),
                implementation_hash: [7; 32],
                test_vectors: Vec::new(),
                cost,
                message_catalog: vec![MessageTemplate::try_new("k", "t")?],
                registered_at: 1_700_000_000,
            },
            &COMMITTED,
            op.head,
        )?;
        Ok(unsigned.sign(&key(1)?)?)
    }

    fn usd_cost(payee_len: usize) -> OutletCost {
        OutletCost {
            amount: Amount(1),
            currency: CurrencyCode::from_code("USD").unwrap(),
            payee: DID::from("p".repeat(payee_len)),
            cost_formula: None,
        }
    }

    #[test]
    fn the_header_digest_equals_the_registration_digest() -> TestResult {
        for cost in [None, Some(usd_cost(9))] {
            let registration = signed_registration(cost)?;
            let header = registration.header();
            assert_eq!(header.digest(&COMMITTED), registration.digest(&COMMITTED));
            let decoded = OutletRegistrationHeader::decode(&header.encode())?;
            assert_eq!(decoded, header);
            assert_eq!(decoded.digest(&COMMITTED), registration.digest(&COMMITTED));
            assert_eq!(
                decoded.signature_digest(),
                &sha(registration.signature().as_bytes())
            );
        }
        Ok(())
    }

    #[test]
    fn a_header_cost_of_512_bytes_decodes_and_513_is_refused() -> TestResult {
        let mut header = signed_registration(Some(usd_cost(500)))?.header();
        assert_eq!(
            header.cost().map(|cost| cost_messagepack(cost).len()),
            Some(512)
        );
        assert!(OutletRegistrationHeader::decode(&header.encode()).is_ok());
        header.cost = Some(usd_cost(501));
        assert_eq!(
            OutletRegistrationHeader::decode(&header.encode()),
            Err(OutletHeaderError::CostTooLarge { actual: 513 })
        );
        Ok(())
    }

    /// Vector 111's header with element `index` replaced by `element`.
    fn with_element(index: usize, element: &[u8]) -> Vec<u8> {
        let header = OutletRegistrationHeader::decode(&vector_111_header()).unwrap();
        let mut elements: Vec<Vec<u8>> = Vec::new();
        let mut one = |write: &dyn Fn(&mut Vec<u8>)| {
            let mut buf = Vec::new();
            write(&mut buf);
            elements.push(buf);
        };
        one(&|b| write_str(b, &header.outlet_id));
        one(&|b| write_uint(b, 0));
        one(&|b| write_uint(b, 1));
        one(&|b| write_array_len(b, 0));
        one(&|b| write_str(b, &header.name));
        one(&|b| write_bin(b, &header.description_hash));
        one(&|b| write_str(b, &header.operator_did.0));
        one(&|b| write_bin(b, &header.schema_hash));
        one(&|b| write_bin(b, &header.implementation_hash));
        one(&|b| write_bin(b, &header.test_vectors_hash));
        one(&|b| write_nil(b));
        one(&|b| write_bin(b, &header.catalog_hash));
        one(&|b| write_uint(b, header.registered_at));
        one(&|b| write_bin(b, &header.key_state_head));
        one(&|b| write_bin(b, &header.signature_digest));
        assert_eq!(elements.concat().len() + 1, vector_111_header().len());
        elements[index] = element.to_vec();
        let mut bytes = vec![0x9f];
        bytes.extend(elements.concat());
        bytes
    }

    #[test]
    fn a_kind_byte_other_than_0_or_1_is_refused() {
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(1, &[0x02])),
            Err(OutletHeaderError::Kind(2))
        );
    }

    #[test]
    fn a_read_bit_above_0x08_is_refused() {
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(2, &[0x10])),
            Err(OutletHeaderError::Terms(RegistrationError::ReadAreas {
                bits: 0x10
            }))
        );
    }

    #[test]
    fn declared_capabilities_out_of_order_are_refused() {
        let mut caps = vec![0x92, 0xad];
        caps.extend_from_slice(b"messages:read");
        caps.push(0xad);
        caps.extend_from_slice(b"member:invite");
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(3, &caps)),
            Err(OutletHeaderError::Terms(
                RegistrationError::CapabilitiesOrder {
                    name: "member:invite".to_owned()
                }
            ))
        );
    }

    /// The decoder refuses a declared capability a ceiling refuses
    /// (§5.3.1.1), as the terms do: the log form `custom:{name}` of a
    /// custom capability, and a custom name holding a control or
    /// HTML-special character.
    #[test]
    fn a_declared_capability_a_ceiling_refuses_is_refused() {
        for name in [
            "custom:payments:read",
            "custom:outlet_call:*",
            "custom:messages:read",
            "pay\nments:read",
            "pay<b>:read",
        ] {
            let mut caps = vec![0x91, 0xa0 | u8::try_from(name.len()).unwrap()];
            caps.extend_from_slice(name.as_bytes());
            assert_eq!(
                OutletRegistrationHeader::decode(&with_element(3, &caps)),
                Err(OutletHeaderError::Terms(
                    RegistrationError::CapabilityName {
                        name: name.to_owned()
                    }
                )),
                "{name:?}"
            );
        }
    }

    #[test]
    fn a_hash_of_another_length_is_refused() {
        for actual in [31_u8, 33] {
            let mut hash = vec![0xc4, actual];
            hash.extend_from_slice(&vec![0; usize::from(actual)]);
            assert_eq!(
                OutletRegistrationHeader::decode(&with_element(7, &hash)),
                Err(OutletHeaderError::Length {
                    field: OutletHeaderField::SchemaHash,
                    actual: usize::from(actual),
                    expected: 32
                })
            );
        }
    }

    /// A `signature_digest` of 31 bytes, or a 64-byte P-256 signature in its
    /// place, is refused.
    #[test]
    fn a_signature_digest_of_another_length_is_refused() {
        for actual in [31_u8, 64] {
            let mut element = vec![0xc4, actual];
            element.extend_from_slice(&vec![0; usize::from(actual)]);
            assert_eq!(
                OutletRegistrationHeader::decode(&with_element(14, &element)),
                Err(OutletHeaderError::Length {
                    field: OutletHeaderField::SignatureDigest,
                    actual: usize::from(actual),
                    expected: 32
                })
            );
        }
    }

    #[test]
    fn a_cost_that_is_neither_bin_nor_nil_is_refused() {
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(10, &[0xa1, b'x'])),
            Err(OutletHeaderError::Field(OutletHeaderField::Cost))
        );
    }

    #[test]
    fn cost_bytes_that_are_no_outlet_cost_are_refused() {
        for cost in [&[0xc4, 0x01, 0x90][..], &[0xc4, 0x01, 0x93][..]] {
            assert_eq!(
                OutletRegistrationHeader::decode(&with_element(10, cost)),
                Err(OutletHeaderError::Field(OutletHeaderField::Cost))
            );
        }
        let mut bad_currency = vec![
            0xc4, 0x11, 0x94, 0x01, 0xc4, 0x04, 0, 0, 0, 0, 0xa1, b'p', 0xc0,
        ];
        bad_currency[1] = u8::try_from(bad_currency.len() - 2).unwrap();
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(10, &bad_currency)),
            Err(OutletHeaderError::Field(OutletHeaderField::Cost))
        );
    }

    #[test]
    fn cost_bytes_with_a_byte_after_the_cost_are_refused_as_non_canonical() {
        // Amount 0: Vector 111's outlet is a Query, so a positive amount
        // would meet the cost floor first.
        let cost = [
            0x94, 0x00, 0xc4, 0x04, b'U', b'S', b'D', 0, 0xa1, b'p', 0xc0, 0xc0,
        ];
        let mut element = vec![0xc4, u8::try_from(cost.len()).unwrap()];
        element.extend_from_slice(&cost);
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(10, &element)),
            Err(OutletHeaderError::NonCanonical)
        );
    }

    #[test]
    fn a_cost_array_of_three_holding_four_elements_is_refused() {
        let cost = [
            0x93, 0x01, 0xc4, 0x04, b'U', b'S', b'D', 0, 0xa1, b'p', 0xc0,
        ];
        let mut element = vec![0xc4, u8::try_from(cost.len()).unwrap()];
        element.extend_from_slice(&cost);
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(10, &element)),
            Err(OutletHeaderError::Field(OutletHeaderField::Cost))
        );
    }

    #[test]
    fn a_cost_with_a_longer_amount_form_is_refused_as_non_canonical() {
        // Amount 0 written as uint 16: Vector 111's outlet is a Query.
        let cost = [
            0x94, 0xcd, 0x00, 0x00, 0xc4, 0x04, b'U', b'S', b'D', 0, 0xa1, b'p', 0xc0,
        ];
        let mut element = vec![0xc4, u8::try_from(cost.len()).unwrap()];
        element.extend_from_slice(&cost);
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(10, &element)),
            Err(OutletHeaderError::NonCanonical)
        );
    }

    #[test]
    fn a_longer_integer_form_is_refused_as_non_canonical() {
        let mut long = vec![0xcf];
        long.extend_from_slice(&1_700_000_000_u64.to_be_bytes());
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(12, &long)),
            Err(OutletHeaderError::NonCanonical)
        );
    }

    #[test]
    fn a_longer_string_form_is_refused_as_non_canonical() {
        let mut long = vec![0xd9, 10];
        long.extend_from_slice(b"KAT outlet");
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(4, &long)),
            Err(OutletHeaderError::NonCanonical)
        );
    }

    #[test]
    fn another_array_length_is_refused() {
        let mut bytes = vector_111_header();
        bytes[0] = 0x9e;
        assert_eq!(
            OutletRegistrationHeader::decode(&bytes),
            Err(OutletHeaderError::NonCanonical)
        );
        bytes[0] = 0xa1;
        assert_eq!(
            OutletRegistrationHeader::decode(&bytes),
            Err(OutletHeaderError::Shape)
        );
    }

    #[test]
    fn a_trailing_byte_is_refused() {
        let mut bytes = vector_111_header();
        bytes.push(0x00);
        assert_eq!(
            OutletRegistrationHeader::decode(&bytes),
            Err(OutletHeaderError::NonCanonical)
        );
    }

    #[test]
    fn a_truncated_header_is_refused() {
        let bytes = vector_111_header();
        assert_eq!(
            OutletRegistrationHeader::decode(&bytes[..bytes.len() - 1]),
            Err(OutletHeaderError::Field(OutletHeaderField::SignatureDigest))
        );
    }

    #[test]
    fn a_capability_count_above_the_bytes_left_is_refused() {
        assert_eq!(
            OutletRegistrationHeader::decode(&with_element(3, &[0xdd, 0xff, 0xff, 0xff, 0xff])),
            Err(OutletHeaderError::Field(
                OutletHeaderField::DeclaredCapabilities
            ))
        );
    }
}
