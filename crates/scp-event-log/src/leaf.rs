//! The event-log leaf of `09-security-model.md` §9.5.2 "Event".
//!
//! [`Event`] is the leaf a running context appends: its preimage is the
//! `"SCP-EVENT-V2:"` preimage of §9.5.2, which ends with `signing_key_id` and
//! `key_state_head`, and its wire form is the 9-element array of
//! `07-trust-validation-and-capabilities.md` §7.3.1.1 "The leaf bound".
//!
//! A leaf names its signature by `signature_digest`, the SHA-256 of the
//! 4,732-byte signature field of `09-security-model.md` §9.5, and the field
//! itself travels beside the leaf (§7.3.1.1, "Signatures beside the block").
//! A `"#ctx"` leaf has no signer, and its `signature_digest` is 32 zero bytes,
//! which name no signature.
//!
//! Every field of [`Event`] is private, and a value comes from one of two
//! places: [`Event::context_leaf`] builds a leaf a context leaf authors, and a
//! verification that consumes a [`ReceivedLeaf`] returns one.
//! [`ReceivedLeaf::decode`] reads received bytes into a [`ReceivedLeaf`],
//! never an [`Event`], because spec 09 §9.5.2
//! accepts a received leaf only by derivation, by its signature, or by
//! inclusion under a committed log head. [`ReceivedLeaf::verify_context_leaf`]
//! is the derivation check of §7.3.1.1 step 1.6.
//!
//! The crate-root `Event` is the `"SCP-EVENT-V1:"` type, which SCP-336 deletes
//! when it moves every construction to this type.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use scp_crypto::signature_field::ScpSignature;
use scp_did::Identifier;

use crate::tree::{event_type_tag, rfc6962_leaf_hash};
use crate::{EventPayload, EventType};

/// The §9.5.2 domain separator of an [`Event`] preimage.
const DOMAIN: &[u8] = b"SCP-EVENT-V2:";

/// The prefix of a `context_id`'s text form (`05-contexts.md` §5.16.6).
const CONTEXT_ID_PREFIX: &str = "ctx-";

/// Bytes in an identifier's text form: `scp:` and 52 base32 characters
/// (`03-identity.md` §3.1).
const IDENTITY_TEXT_LEN: u32 = 56;

/// Bytes in a `context_id`'s text form: `ctx-` and 64 lowercase hexadecimal
/// characters (`05-contexts.md` §5.16.6).
const CONTEXT_TEXT_LEN: u32 = 68;

/// The deepest nesting a leaf holds: the outer array, the payload array, and
/// the `prev_hash` array. `decode` refuses deeper input before it walks it.
const LEAF_DEPTH: usize = 3;

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

/// The identity or context whose act a leaf records, written on the wire and
/// in the preimage as its text form (`09-security-model.md` §9.5.2 field 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// An identity, written as its identifier's text form.
    Identity(Identifier),
    /// A context, written as its `context_id`: `ctx-` followed by the
    /// lowercase hexadecimal of these 32 bytes, which are
    /// `SHA-256("SCP-CONTEXT-ID-V1:" ‖ genesis_hash)` (`05-contexts.md`
    /// §5.16.6). Only a leaf whose `signing_key_id` is `"#ctx"` names one.
    Context([u8; 32]),
}

impl Actor {
    /// The byte length of this actor's text form.
    const fn text_len(self) -> u32 {
        match self {
            Self::Identity(_) => IDENTITY_TEXT_LEN,
            Self::Context(_) => CONTEXT_TEXT_LEN,
        }
    }
}

/// Parses an actor's text form.
///
/// Returns [`LeafError::ActorText`] when the text is neither the canonical
/// text form of an identifier nor `ctx-` followed by 64 lowercase hexadecimal
/// characters.
impl FromStr for Actor {
    type Err = LeafError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Some(hex_digits) = text.strip_prefix(CONTEXT_ID_PREFIX) {
            let lowercase_hex = hex_digits.len() == 64
                && hex_digits
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !lowercase_hex {
                return Err(LeafError::ActorText);
            }
            let mut digest = [0u8; 32];
            hex::decode_to_slice(hex_digits, &mut digest).map_err(|_| LeafError::ActorText)?;
            return Ok(Self::Context(digest));
        }
        Identifier::from_str(text)
            .map(Self::Identity)
            .map_err(|_| LeafError::ActorText)
    }
}

/// Writes the text form: an identifier's `scp:` form, or a `context_id`.
impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(identifier) => write!(f, "{identifier}"),
            Self::Context(digest) => write!(f, "{CONTEXT_ID_PREFIX}{}", hex::encode(digest)),
        }
    }
}

// ---------------------------------------------------------------------------
// SigningKeyId
// ---------------------------------------------------------------------------

/// A leaf's `signing_key_id`: one of the two values
/// `07-trust-validation-and-capabilities.md` §7.3.1.1 "The leaf bound" admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningKeyId {
    /// `"#active"`: the actor's identity key in the `#active` role signs the
    /// leaf.
    Active,
    /// `"#ctx"`: no key signs the leaf, which carries 32 zero bytes as its
    /// `signature_digest` and 32 zero bytes as its `key_state_head`, and a party
    /// accepts it only by derivation or by inclusion under a committed log
    /// head (`09-security-model.md` §9.5.2).
    Ctx,
}

impl SigningKeyId {
    /// The text form on the wire and in the preimage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "#active",
            Self::Ctx => "#ctx",
        }
    }

    /// The byte length of [`as_str`](Self::as_str).
    const fn text_len(self) -> u32 {
        match self {
            Self::Active => 7,
            Self::Ctx => 4,
        }
    }
}

/// Parses `"#active"` or `"#ctx"`; any other text returns
/// [`LeafError::UnknownKeyId`].
impl FromStr for SigningKeyId {
    type Err = LeafError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "#active" => Ok(Self::Active),
            "#ctx" => Ok(Self::Ctx),
            _ => Err(LeafError::UnknownKeyId),
        }
    }
}

/// Writes [`SigningKeyId::as_str`].
impl fmt::Display for SigningKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A field of an [`Event`], named in a [`LeafError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafField {
    /// `event_type`.
    EventType,
    /// `actor_did`.
    ActorDid,
    /// `timestamp`.
    Timestamp,
    /// `sequence`.
    Sequence,
    /// `payload`.
    Payload,
    /// `prev_hash`.
    PrevHash,
    /// `signature_digest`.
    SignatureDigest,
    /// `signing_key_id`.
    SigningKeyId,
    /// `key_state_head`.
    KeyStateHead,
}

/// Why a leaf could not be built, decoded or verified.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LeafError {
    /// `rmp_serde` failed to encode a leaf while [`Event::context_leaf`] or
    /// [`ReceivedLeaf::decode`] built it. Every field type of the wire form encodes
    /// into a `Vec`, so no input is known to reach this variant.
    #[error("leaf encoding failed: {0}")]
    Encode(String),
    /// The bytes are not a `MessagePack` 9-element `Event` array whose items
    /// have the §7.3.1.1 "The leaf bound" types and widths, or they nest
    /// deeper than a leaf does.
    #[error("leaf bytes are not a 9-element Event array")]
    Malformed,
    /// The bytes decode, but they are not exactly `rmp_serde` of the
    /// `Event` they decode to (§7.3.1.1 step 1.6, "Leaves").
    #[error("leaf bytes are not exactly rmp_serde of the Event they decode to")]
    NonCanonical,
    /// `signing_key_id` is neither `"#active"` nor `"#ctx"`.
    #[error("signing_key_id is neither \"#active\" nor \"#ctx\"")]
    UnknownKeyId,
    /// `actor_did` is neither an identifier's text form nor a `context_id`.
    #[error("actor_did is neither an identifier's text form nor a context_id")]
    ActorText,
    /// `actor_did` is a `context_id` on a leaf whose `signing_key_id` is not
    /// `"#ctx"`; `09-security-model.md` §9.5.2 field 2 admits a `context_id`
    /// only on a `"#ctx"` leaf.
    #[error("a context_id actor on a leaf whose signing_key_id is not \"#ctx\"")]
    ContextActorOnSignedLeaf,
    /// A `"#ctx"` leaf carries a nonzero `signature_digest` or
    /// `key_state_head`; `09-security-model.md` §9.5.2 fixes both at zero
    /// bytes.
    #[error("a \"#ctx\" leaf carries a nonzero {field:?}")]
    ContextLeafNotZero {
        /// The field: `signature_digest` or `key_state_head`.
        field: LeafField,
    },
    /// The payload is longer than the 4-byte length prefix of §9.5.2 field 5
    /// can state.
    #[error("payload of {len} bytes exceeds the 4-byte length prefix")]
    PayloadTooLong {
        /// The payload's length in bytes.
        len: usize,
    },
    /// A field of the leaf differs from the value derivation gives.
    #[error("{field:?} differs from the value derivation gives")]
    Mismatch {
        /// The field the check found different.
        field: LeafField,
    },
}

// ---------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------

/// An event-log leaf (`09-security-model.md` §9.5.2 "Event") that its holder
/// built or verified.
///
/// Its fields are private, so a value carries a `signing_key_id` and a
/// `key_state_head` that §9.5.2 admits. [`Event::context_leaf`] builds a leaf a
/// context leaf authors, and [`ReceivedLeaf::verify_context_leaf`] turns a
/// received leaf into one.
///
/// ```
/// use scp_event_log::leaf::{Actor, ContextLeafInputs, Event, ReceivedLeaf, SigningKeyId};
/// use scp_event_log::{EventPayload, EventType};
///
/// // The founding region's first leaf names the context's creator
/// // (`05-contexts.md` §5.16.6).
/// let creator: Actor = "scp:cqsrn5g3cgztf3ele3c4eqlsnztjsp46i42ytpgqx77qomkdzvaa".parse()?;
/// let inputs = ContextLeafInputs {
///     event_type: EventType::ContextCreated,
///     actor_did: creator,
///     timestamp: 1_700_000_000,
///     sequence: 0,
///     payload: EventPayload::default(),
///     prev_hash: [0; 32],
/// };
/// let leaf = Event::context_leaf(inputs.clone())?;
/// assert_eq!(leaf.signing_key_id(), SigningKeyId::Ctx);
///
/// // A receiver holds an `Event` only after the derivation check.
/// fn apply(_: &Event) {}
/// let received = ReceivedLeaf::decode(leaf.encode())?;
/// apply(&received.verify_context_leaf(&inputs)?);
/// # Ok::<(), scp_event_log::leaf::LeafError>(())
/// ```
///
/// A decoded leaf is not an `Event`:
///
/// ```compile_fail,E0308
/// # use scp_event_log::leaf::{Event, ReceivedLeaf};
/// fn apply(_: &Event) {}
/// apply(&ReceivedLeaf::decode(&[]).unwrap());
/// ```
///
/// No caller sets `signature_digest`, `signing_key_id` or `key_state_head`:
///
/// ```compile_fail,E0616
/// # use scp_event_log::leaf::{Actor, ContextLeafInputs, Event};
/// # use scp_event_log::{EventPayload, EventType};
/// # let mut leaf = Event::context_leaf(ContextLeafInputs { event_type: EventType::ContextCreated, actor_did: Actor::Context([0; 32]), timestamp: 0, sequence: 0, payload: EventPayload::default(), prev_hash: [0; 32] }).unwrap();
/// leaf.signature_digest = [1; 32];
/// ```
///
/// ```compile_fail,E0616
/// # use scp_event_log::leaf::{Actor, ContextLeafInputs, Event, SigningKeyId};
/// # use scp_event_log::{EventPayload, EventType};
/// # let mut leaf = Event::context_leaf(ContextLeafInputs { event_type: EventType::ContextCreated, actor_did: Actor::Context([0; 32]), timestamp: 0, sequence: 0, payload: EventPayload::default(), prev_hash: [0; 32] }).unwrap();
/// leaf.signing_key_id = SigningKeyId::Active;
/// ```
///
/// ```compile_fail,E0616
/// # use scp_event_log::leaf::{Actor, ContextLeafInputs, Event};
/// # use scp_event_log::{EventPayload, EventType};
/// # let mut leaf = Event::context_leaf(ContextLeafInputs { event_type: EventType::ContextCreated, actor_did: Actor::Context([0; 32]), timestamp: 0, sequence: 0, payload: EventPayload::default(), prev_hash: [0; 32] }).unwrap();
/// leaf.key_state_head = [1; 32];
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// `event_type`, which clippy's `struct_field_names` forbids as a field
    /// name of a type named `Event`.
    kind: EventType,
    actor_did: Actor,
    timestamp: u64,
    sequence: u64,
    payload: EventPayload,
    /// The byte length of `payload.data`, which every constructor checks
    /// against the 4-byte prefix of §9.5.2 field 5.
    payload_len: u32,
    prev_hash: [u8; 32],
    signature_digest: [u8; 32],
    signing_key_id: SigningKeyId,
    key_state_head: [u8; 32],
    /// The canonical wire bytes, which every constructor encodes once.
    bytes: Vec<u8>,
}

/// The six fields of a context-leaf leaf that the running context supplies.
///
/// `07-trust-validation-and-capabilities.md` §7.3.1.1 step
/// 1.6, "Author fields of a context leaf's leaves", and `05-contexts.md`
/// §5.16.6, "Founding region", fix each one; the other three fields are the
/// `"#ctx"` constants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextLeafInputs {
    /// The leaf's event type.
    pub event_type: EventType,
    /// The identity or context whose signed act authorizes the leaf, or the
    /// context's `creator` for a leaf before the founding Commit.
    pub actor_did: Actor,
    /// The leaf's timestamp, in Unix seconds: `created_at_secs` in the
    /// founding region.
    pub timestamp: u64,
    /// The leaf's position in its log.
    pub sequence: u64,
    /// The leaf's payload.
    pub payload: EventPayload,
    /// The leaf hash of the preceding leaf, or 32 zero bytes at sequence 0.
    pub prev_hash: [u8; 32],
}

/// The seven fields of a member's `"#active"` leaf that its actor supplies
/// and signs (`09-security-model.md` §9.5.2 "Event"); `signing_key_id` is
/// `"#active"`.
///
/// The signature is over [`member_leaf_preimage`], and the leaf's eighth
/// field, `signature_digest`, names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberLeafInputs {
    /// The leaf's event type.
    pub event_type: EventType,
    /// The identity whose act the leaf records and whose `#active` key signs
    /// it.
    pub actor: Identifier,
    /// The leaf's timestamp, in Unix seconds.
    pub timestamp: u64,
    /// The leaf's position in its log.
    pub sequence: u64,
    /// The leaf's payload.
    pub payload: EventPayload,
    /// The leaf hash of the preceding leaf, or 32 zero bytes at sequence 0.
    pub prev_hash: [u8; 32],
    /// The actor's key-state head when it signed.
    pub key_state_head: [u8; 32],
}

impl MemberLeafInputs {
    fn into_fields(self, signature_digest: [u8; 32]) -> Fields {
        Fields {
            kind: self.event_type,
            actor_did: Actor::Identity(self.actor),
            timestamp: self.timestamp,
            sequence: self.sequence,
            payload: self.payload,
            prev_hash: self.prev_hash,
            signature_digest,
            signing_key_id: SigningKeyId::Active,
            key_state_head: self.key_state_head,
        }
    }
}

/// The §9.5.2 preimage a member's `#active` key signs whole for the leaf
/// `inputs` describes (`09-security-model.md` §9.5). It omits
/// `signature_digest`, which names the signature.
///
/// # Errors
///
/// As [`Event::context_leaf`].
pub fn member_leaf_preimage(inputs: &MemberLeafInputs) -> Result<Vec<u8>, LeafError> {
    Ok(Event::build(inputs.clone().into_fields([0u8; 32]))?.preimage())
}

/// The `signature_digest` that names `signature`: SHA-256 of its 4,732-byte
/// field (§7.3.1.1, "Signatures beside the block").
#[must_use]
pub fn signature_digest(signature: &ScpSignature) -> [u8; 32] {
    Sha256::digest(signature.as_bytes()).into()
}

/// Why a received leaf is not a member's verified leaf.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MemberLeafError<E> {
    /// The leaf is a `"#ctx"` leaf, which no member key signs.
    #[error("a \"#ctx\" leaf is not a member's leaf")]
    ContextLeaf,
    /// The signature field's SHA-256 is not the leaf's `signature_digest`.
    #[error("the signature field does not hash to the leaf's signature_digest")]
    DigestMismatch,
    /// The signature check rejected the leaf.
    #[error("member leaf signature rejected: {0}")]
    Verify(E),
}

/// Every field of an [`Event`] but its encoding.
struct Fields {
    kind: EventType,
    actor_did: Actor,
    timestamp: u64,
    sequence: u64,
    payload: EventPayload,
    prev_hash: [u8; 32],
    signature_digest: [u8; 32],
    signing_key_id: SigningKeyId,
    key_state_head: [u8; 32],
}

/// The wire form: `07-trust-validation-and-capabilities.md` §7.3.1.1 "The
/// leaf bound" fixes this order, which differs from the §9.5.2 preimage
/// order. `rmp_serde::to_vec` writes a struct as an array of its fields.
#[derive(Serialize, Deserialize)]
struct Wire {
    event_type: EventType,
    actor_did: String,
    timestamp: u64,
    sequence: u64,
    payload: EventPayload,
    prev_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    signature_digest: [u8; 32],
    signing_key_id: String,
    #[serde(with = "serde_bytes")]
    key_state_head: [u8; 32],
}

/// Generates the read accessors and the hashing methods that [`Event`] and
/// [`ReceivedLeaf`] both expose. Each type supplies a private `core` that
/// returns the held [`Event`].
macro_rules! leaf_reads {
    () => {
        /// The leaf's event type.
        #[must_use]
        pub const fn event_type(&self) -> EventType {
            self.core().kind
        }

        /// The identity or context whose act the leaf records.
        #[must_use]
        pub const fn actor_did(&self) -> Actor {
            self.core().actor_did
        }

        /// The leaf's timestamp, in Unix seconds.
        #[must_use]
        pub const fn timestamp(&self) -> u64 {
            self.core().timestamp
        }

        /// The leaf's position in its log.
        #[must_use]
        pub const fn sequence(&self) -> u64 {
            self.core().sequence
        }

        /// The leaf's payload.
        #[must_use]
        pub const fn payload(&self) -> &EventPayload {
            &self.core().payload
        }

        /// The leaf hash of the preceding leaf, or 32 zero bytes at sequence 0.
        #[must_use]
        pub const fn prev_hash(&self) -> &[u8; 32] {
            &self.core().prev_hash
        }

        /// SHA-256 of the 4,732-byte field of the leaf's signature, or 32
        /// zero bytes on a `"#ctx"` leaf, which name no signature.
        #[must_use]
        pub const fn signature_digest(&self) -> &[u8; 32] {
            &self.core().signature_digest
        }

        /// The role whose key signs the leaf, or `"#ctx"`.
        #[must_use]
        pub const fn signing_key_id(&self) -> SigningKeyId {
            self.core().signing_key_id
        }

        /// The actor's key-state head when it signed, or 32 zero bytes on a
        /// `"#ctx"` leaf.
        #[must_use]
        pub const fn key_state_head(&self) -> &[u8; 32] {
            &self.core().key_state_head
        }

        /// The §9.5.2 preimage: `"SCP-EVENT-V2:"` followed by the eight fields
        /// of the §9.5.2 table in table order, which the actor's identity key
        /// signs whole. It omits `signature_digest`, which names the
        /// signature.
        #[must_use]
        pub fn preimage(&self) -> Vec<u8> {
            self.core().preimage_bytes()
        }

        /// `SHA-256` of [`preimage`](Self::preimage): the leaf's canonical
        /// hash, which names its preimage and which no key signs (§9.5).
        #[must_use]
        pub fn canonical_hash(&self) -> [u8; 32] {
            Sha256::digest(self.core().preimage_bytes()).into()
        }

        /// The leaf's bytes: `rmp_serde` of the 9-element array of §7.3.1.1
        /// "The leaf bound".
        #[must_use]
        pub fn encode(&self) -> &[u8] {
            &self.core().bytes
        }

        /// The RFC 6962 leaf hash: `SHA-256(0x00 ‖ encode(self))`.
        #[must_use]
        pub fn leaf_hash(&self) -> [u8; 32] {
            rfc6962_leaf_hash(&self.core().bytes)
        }
    };
}

impl Event {
    /// Builds a leaf a context leaf authors: `signing_key_id` `"#ctx"`, 32
    /// zero bytes as `key_state_head` and 32 zero bytes as `signature_digest`,
    /// the values `09-security-model.md` §9.5.2 fixes for a leaf no key signs.
    ///
    /// # Errors
    ///
    /// - [`LeafError::PayloadTooLong`] when the payload exceeds the 4-byte
    ///   length prefix of §9.5.2 field 5.
    /// - [`LeafError::Encode`] when `rmp_serde` fails to encode the leaf.
    pub fn context_leaf(inputs: ContextLeafInputs) -> Result<Self, LeafError> {
        Self::build(Fields {
            kind: inputs.event_type,
            actor_did: inputs.actor_did,
            timestamp: inputs.timestamp,
            sequence: inputs.sequence,
            payload: inputs.payload,
            prev_hash: inputs.prev_hash,
            signature_digest: [0u8; 32],
            signing_key_id: SigningKeyId::Ctx,
            key_state_head: [0u8; 32],
        })
    }

    /// Builds a member's `"#active"` leaf from `inputs` and `signature`, the
    /// field of the actor's composite signature over [`member_leaf_preimage`]
    /// of the same inputs (§9.5.2). The leaf names the field by
    /// [`signature_digest`]; the field travels beside it.
    ///
    /// # Errors
    ///
    /// As [`Event::context_leaf`].
    pub fn member_leaf(
        inputs: MemberLeafInputs,
        signature: &ScpSignature,
    ) -> Result<Self, LeafError> {
        Self::build(inputs.into_fields(signature_digest(signature)))
    }

    /// Encodes `fields` once and holds them.
    fn build(fields: Fields) -> Result<Self, LeafError> {
        let payload_len = payload_len(fields.payload.data.len())?;
        let wire = Wire {
            event_type: fields.kind,
            actor_did: fields.actor_did.to_string(),
            timestamp: fields.timestamp,
            sequence: fields.sequence,
            payload: fields.payload,
            prev_hash: fields.prev_hash,
            signature_digest: fields.signature_digest,
            signing_key_id: fields.signing_key_id.as_str().to_owned(),
            key_state_head: fields.key_state_head,
        };
        let bytes = rmp_serde::to_vec(&wire).map_err(|e| LeafError::Encode(e.to_string()))?;
        Ok(Self {
            kind: wire.event_type,
            actor_did: fields.actor_did,
            timestamp: wire.timestamp,
            sequence: wire.sequence,
            payload: wire.payload,
            payload_len,
            prev_hash: wire.prev_hash,
            signature_digest: wire.signature_digest,
            signing_key_id: fields.signing_key_id,
            key_state_head: wire.key_state_head,
            bytes,
        })
    }

    leaf_reads!();

    /// The value the shared accessors read.
    const fn core(&self) -> &Self {
        self
    }

    /// The §9.5.2 preimage of this leaf.
    fn preimage_bytes(&self) -> Vec<u8> {
        let actor = self.actor_did.to_string();
        let key_id = self.signing_key_id.as_str();
        let mut out = Vec::with_capacity(
            DOMAIN.len()
                + 2
                + 4
                + actor.len()
                + 8
                + 8
                + 4
                + self.payload.data.len()
                + 32
                + 4
                + key_id.len()
                + 32,
        );
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&event_type_tag(&self.kind).to_be_bytes());
        out.extend_from_slice(&self.actor_did.text_len().to_be_bytes());
        out.extend_from_slice(actor.as_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload.data);
        out.extend_from_slice(&self.prev_hash);
        out.extend_from_slice(&self.signing_key_id.text_len().to_be_bytes());
        out.extend_from_slice(key_id.as_bytes());
        out.extend_from_slice(&self.key_state_head);
        out
    }
}

// ---------------------------------------------------------------------------
// ReceivedLeaf
// ---------------------------------------------------------------------------

/// A leaf read from received bytes that no verification has accepted yet.
///
/// Spec 09 §9.5.2 accepts a `"#ctx"` leaf only by derivation or by inclusion
/// under a committed log head, and a member's leaf only by its signature, so a
/// `ReceivedLeaf` is not an [`Event`] and converts into one only through a
/// verification that consumes it. It exposes every field read-only, its
/// bytes, its preimage and its leaf hash, so a verifier can choose its check
/// and check inclusion before it verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedLeaf {
    leaf: Event,
}

impl ReceivedLeaf {
    leaf_reads!();

    /// The value the shared accessors read. It stays private, so no caller
    /// reaches an [`Event`] without a verification.
    const fn core(&self) -> &Event {
        &self.leaf
    }

    /// Reads a leaf from received bytes. A verification that consumes the
    /// result turns it into an [`Event`].
    ///
    /// # Errors
    ///
    /// - [`LeafError::Malformed`] when the bytes are not a 9-element `Event`
    ///   array, when `signature_digest` or `key_state_head` is not 32 bytes,
    ///   or when the bytes nest deeper than a leaf does.
    /// - [`LeafError::UnknownKeyId`] when `signing_key_id` is neither
    ///   `"#active"` nor `"#ctx"`.
    /// - [`LeafError::ActorText`] when `actor_did` is neither text form.
    /// - [`LeafError::ContextActorOnSignedLeaf`] when a `"#active"` leaf names
    ///   a `context_id`.
    /// - [`LeafError::ContextLeafNotZero`] when a `"#ctx"` leaf carries a
    ///   nonzero `signature_digest` or `key_state_head`.
    /// - [`LeafError::NonCanonical`] when the bytes are not exactly
    ///   [`encode`](Self::encode) of the value they decode to.
    /// - [`LeafError::Encode`] when `rmp_serde` fails to re-encode the value.
    pub fn decode(bytes: &[u8]) -> Result<Self, LeafError> {
        let mut deserializer = rmp_serde::Deserializer::from_read_ref(bytes);
        deserializer.set_max_depth(LEAF_DEPTH);
        let wire = Wire::deserialize(&mut deserializer).map_err(|_| LeafError::Malformed)?;
        let signing_key_id = SigningKeyId::from_str(&wire.signing_key_id)?;
        let actor_did = Actor::from_str(&wire.actor_did)?;
        match signing_key_id {
            SigningKeyId::Active => {
                if matches!(actor_did, Actor::Context(_)) {
                    return Err(LeafError::ContextActorOnSignedLeaf);
                }
            }
            SigningKeyId::Ctx => {
                if wire.signature_digest != [0u8; 32] {
                    return Err(LeafError::ContextLeafNotZero {
                        field: LeafField::SignatureDigest,
                    });
                }
                if wire.key_state_head != [0u8; 32] {
                    return Err(LeafError::ContextLeafNotZero {
                        field: LeafField::KeyStateHead,
                    });
                }
            }
        }
        // A MessagePack binary states its length in at most 32 bits, so this
        // refusal guards the invariant `payload_len` carries, not an input.
        let payload_len = payload_len(wire.payload.data.len())?;
        let canonical = rmp_serde::to_vec(&wire).map_err(|e| LeafError::Encode(e.to_string()))?;
        if canonical != bytes {
            return Err(LeafError::NonCanonical);
        }
        Ok(Self {
            leaf: Event {
                kind: wire.event_type,
                actor_did,
                timestamp: wire.timestamp,
                sequence: wire.sequence,
                payload: wire.payload,
                payload_len,
                prev_hash: wire.prev_hash,
                signature_digest: wire.signature_digest,
                signing_key_id,
                key_state_head: wire.key_state_head,
                bytes: canonical,
            },
        })
    }

    /// Verifies a leaf a context leaf authors by derivation, and returns it
    /// as an [`Event`]: the leaf is a `"#ctx"` leaf and its six other fields
    /// equal `expected`, the values the verifier derived
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6). No
    /// signature is checked, because no key signs such a leaf. A `"#ctx"`
    /// leaf's zero `signature_digest` and `key_state_head` hold for every
    /// received leaf, because [`ReceivedLeaf::decode`] refuses any other.
    ///
    /// # Errors
    ///
    /// Returns [`LeafError::Mismatch`] naming `signing_key_id` when the leaf
    /// is not a `"#ctx"` leaf, and otherwise the first of the six fields, in
    /// §9.5.2 order, that differs.
    pub fn verify_context_leaf(self, expected: &ContextLeafInputs) -> Result<Event, LeafError> {
        let leaf = &self.leaf;
        let checks = [
            (
                leaf.signing_key_id == SigningKeyId::Ctx,
                LeafField::SigningKeyId,
            ),
            (leaf.kind == expected.event_type, LeafField::EventType),
            (leaf.actor_did == expected.actor_did, LeafField::ActorDid),
            (leaf.timestamp == expected.timestamp, LeafField::Timestamp),
            (leaf.sequence == expected.sequence, LeafField::Sequence),
            (leaf.payload == expected.payload, LeafField::Payload),
            (leaf.prev_hash == expected.prev_hash, LeafField::PrevHash),
        ];
        match checks.iter().find(|(equal, _)| !equal) {
            Some(&(_, field)) => Err(LeafError::Mismatch { field }),
            None => Ok(self.leaf),
        }
    }
}

impl ReceivedLeaf {
    /// Verifies a member's `"#active"` leaf by `signature`, the signature
    /// field that travels beside it, and returns it as an [`Event`]: the
    /// field's SHA-256 is the leaf's `signature_digest`, and `verify`
    /// receives the actor, the leaf's whole §9.5.2 preimage and the field, and
    /// decides under the arm the leaf's route takes.
    ///
    /// # Errors
    ///
    /// [`MemberLeafError::ContextLeaf`] for a `"#ctx"` leaf,
    /// [`MemberLeafError::DigestMismatch`] for a field the leaf does not
    /// name, and [`MemberLeafError::Verify`] with `verify`'s error.
    pub fn verify_member_leaf<E>(
        self,
        signature: &ScpSignature,
        verify: impl FnOnce(&Identifier, &[u8], &ScpSignature) -> Result<(), E>,
    ) -> Result<Event, MemberLeafError<E>> {
        let leaf = &self.leaf;
        let Actor::Identity(actor) = leaf.actor_did else {
            return Err(MemberLeafError::ContextLeaf);
        };
        if leaf.signing_key_id != SigningKeyId::Active {
            return Err(MemberLeafError::ContextLeaf);
        }
        if signature_digest(signature) != leaf.signature_digest {
            return Err(MemberLeafError::DigestMismatch);
        }
        verify(&actor, &leaf.preimage(), signature).map_err(MemberLeafError::Verify)?;
        Ok(self.leaf)
    }
}

/// The 4-byte length prefix of a payload of `len` bytes (§9.5.2 field 5).
fn payload_len(len: usize) -> Result<u32, LeafError> {
    u32::try_from(len).map_err(|_| LeafError::PayloadTooLong { len })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Hand-written MessagePack and preimage assembly. The expected bytes in
    // these tests come from the §7.3.1.1 "The leaf bound" layout and the
    // §9.5.2 table, never from `rmp_serde` or from `preimage`.

    fn mp_str(s: &str) -> Vec<u8> {
        let len = s.len();
        let mut out = if len < 32 {
            vec![0xa0 | u8::try_from(len).unwrap()]
        } else {
            vec![0xd9, u8::try_from(len).unwrap()]
        };
        out.extend_from_slice(s.as_bytes());
        out
    }

    fn mp_uint(v: u64) -> Vec<u8> {
        if v < 0x80 {
            vec![u8::try_from(v).unwrap()]
        } else if v < 0x100 {
            vec![0xcc, u8::try_from(v).unwrap()]
        } else if v < 0x1_0000 {
            let mut out = vec![0xcd];
            out.extend_from_slice(&u16::try_from(v).unwrap().to_be_bytes());
            out
        } else if v < 0x1_0000_0000 {
            let mut out = vec![0xce];
            out.extend_from_slice(&u32::try_from(v).unwrap().to_be_bytes());
            out
        } else {
            let mut out = vec![0xcf];
            out.extend_from_slice(&v.to_be_bytes());
            out
        }
    }

    fn mp_bin(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0xc4, u8::try_from(raw.len()).unwrap()];
        out.extend_from_slice(raw);
        out
    }

    /// A `[u8; 32]` without `serde_bytes`: an array16 of 32 integers.
    fn mp_int_array(raw: &[u8; 32]) -> Vec<u8> {
        let mut out = vec![0xdc, 0x00, 0x20];
        for &b in raw {
            out.extend(mp_uint(u64::from(b)));
        }
        out
    }

    /// The nine items of one leaf, as the test writes them by hand.
    #[derive(Clone)]
    struct Fields {
        name: &'static str,
        tag: u16,
        actor: String,
        timestamp: u64,
        sequence: u64,
        payload: Vec<u8>,
        prev: [u8; 32],
        signature_digest: Vec<u8>,
        key_id: &'static str,
        head: Vec<u8>,
    }

    fn identity(byte: u8) -> Identifier {
        Identifier::from_bytes([byte; 32])
    }

    /// An `"#active"` leaf with zero signature digest and head, which every field
    /// mutation below starts from.
    fn active_fields() -> Fields {
        Fields {
            name: "MemberJoined",
            tag: 4,
            actor: identity(0x11).to_string(),
            timestamp: 1_700_000_123,
            sequence: 300,
            payload: vec![0x92, 0xa1, 0x61, 0xa1, 0x62],
            prev: [0xa7; 32],
            signature_digest: vec![0; 32],
            key_id: "#active",
            head: vec![0; 32],
        }
    }

    fn ctx_fields() -> Fields {
        Fields {
            key_id: "#ctx",
            actor: format!("ctx-{}", "3c".repeat(32)),
            ..active_fields()
        }
    }

    /// `07-trust-validation-and-capabilities.md` §7.3.1.1 "The leaf bound".
    fn wire_bytes(f: &Fields) -> Vec<u8> {
        let mut out = vec![0x99];
        out.extend(mp_str(f.name));
        out.extend(mp_str(&f.actor));
        out.extend(mp_uint(f.timestamp));
        out.extend(mp_uint(f.sequence));
        out.push(0x91);
        out.extend(mp_bin(&f.payload));
        out.extend(mp_int_array(&f.prev));
        out.extend(mp_bin(&f.signature_digest));
        out.extend(mp_str(f.key_id));
        out.extend(mp_bin(&f.head));
        out
    }

    /// `09-security-model.md` §9.5.2 "Event", field by field.
    fn spec_preimage(f: &Fields) -> Vec<u8> {
        let mut out = b"SCP-EVENT-V2:".to_vec();
        out.extend_from_slice(&f.tag.to_be_bytes());
        out.extend_from_slice(&u32::try_from(f.actor.len()).unwrap().to_be_bytes());
        out.extend_from_slice(f.actor.as_bytes());
        out.extend_from_slice(&f.timestamp.to_be_bytes());
        out.extend_from_slice(&f.sequence.to_be_bytes());
        out.extend_from_slice(&u32::try_from(f.payload.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&f.payload);
        out.extend_from_slice(&f.prev);
        out.extend_from_slice(&u32::try_from(f.key_id.len()).unwrap().to_be_bytes());
        out.extend_from_slice(f.key_id.as_bytes());
        out.extend_from_slice(&f.head);
        out
    }

    fn decode_fields(f: &Fields) -> ReceivedLeaf {
        ReceivedLeaf::decode(&wire_bytes(f)).expect("hand-written leaf decodes")
    }

    #[test]
    fn event_preimage_matches_spec_layout() {
        let signed = Fields {
            head: vec![0x5a; 32],
            signature_digest: vec![0x33; 32],
            ..active_fields()
        };
        for f in [signed, ctx_fields()] {
            let event = decode_fields(&f);
            let expected = spec_preimage(&f);
            assert_eq!(event.preimage(), expected, "{}", f.key_id);
            let digest: [u8; 32] = Sha256::digest(&expected).into();
            assert_eq!(event.canonical_hash(), digest, "{}", f.key_id);
        }
        // The `"#ctx"` preimage ends with BE32(4), "#ctx" and 32 bytes with no
        // length before them.
        let ctx = decode_fields(&ctx_fields()).preimage();
        let tail: Vec<u8> = [&[0, 0, 0, 4][..], b"#ctx", &[0u8; 32]].concat();
        assert!(ctx.ends_with(&tail));
    }

    #[test]
    fn event_v2_signature_covers_every_field() {
        let base = active_fields();
        let base_hash = decode_fields(&base).canonical_hash();
        let changed: [(&str, Fields); 8] = [
            (
                "event_type",
                Fields {
                    name: "MemberLeft",
                    tag: 5,
                    ..base.clone()
                },
            ),
            (
                "actor_did",
                Fields {
                    actor: identity(0x12).to_string(),
                    ..base.clone()
                },
            ),
            (
                "timestamp",
                Fields {
                    timestamp: base.timestamp + 1,
                    ..base.clone()
                },
            ),
            (
                "sequence",
                Fields {
                    sequence: base.sequence + 1,
                    ..base.clone()
                },
            ),
            (
                "payload",
                Fields {
                    payload: vec![0x92, 0xa1, 0x61, 0xa1, 0x63],
                    ..base.clone()
                },
            ),
            (
                "prev_hash",
                Fields {
                    prev: [0xa8; 32],
                    ..base.clone()
                },
            ),
            (
                "signing_key_id",
                Fields {
                    key_id: "#ctx",
                    ..base.clone()
                },
            ),
            (
                "key_state_head",
                Fields {
                    head: vec![0x07; 32],
                    ..base.clone()
                },
            ),
        ];
        for (field, f) in &changed {
            assert_ne!(
                decode_fields(f).canonical_hash(),
                base_hash,
                "changing {field} must change canonical_hash"
            );
        }
        let resigned = Fields {
            signature_digest: vec![0x99; 32],
            ..base
        };
        assert_eq!(
            decode_fields(&resigned).canonical_hash(),
            base_hash,
            "changing signature_digest must not change canonical_hash"
        );
    }

    #[test]
    fn leaf_encodes_as_nine_element_array() {
        let signed = Fields {
            head: vec![0x5a; 32],
            signature_digest: vec![0x33; 32],
            ..active_fields()
        };
        for f in [signed, ctx_fields()] {
            let expected = wire_bytes(&f);
            let encoded = decode_fields(&f).encode().to_vec();
            assert_eq!(encoded[0], 0x99, "a 9-element fixarray header");
            assert_eq!(encoded, expected, "{}", f.key_id);
        }
    }

    #[test]
    fn leaf_hash_prefixes_zero_byte() {
        let f = ctx_fields();
        let mut preimage = vec![0x00];
        preimage.extend(wire_bytes(&f));
        let expected: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(decode_fields(&f).leaf_hash(), expected);
    }

    #[test]
    fn decode_round_trips() {
        let signed = Fields {
            head: vec![0x5a; 32],
            signature_digest: vec![0x33; 32],
            ..active_fields()
        };
        let event = decode_fields(&signed);
        assert_eq!(event.event_type(), EventType::MemberJoined);
        assert_eq!(event.actor_did(), Actor::Identity(identity(0x11)));
        assert_eq!(event.timestamp(), 1_700_000_123);
        assert_eq!(event.sequence(), 300);
        assert_eq!(event.payload().data, signed.payload);
        assert_eq!(event.prev_hash(), &[0xa7; 32]);
        assert_eq!(event.signature_digest(), &[0x33; 32]);
        assert_eq!(event.signing_key_id(), SigningKeyId::Active);
        assert_eq!(event.key_state_head(), &[0x5a; 32]);
        assert_eq!(ReceivedLeaf::decode(event.encode()).unwrap(), event);

        let ctx = decode_fields(&ctx_fields());
        assert_eq!(ctx.actor_did(), Actor::Context([0x3c; 32]));
        assert_eq!(ctx.signing_key_id(), SigningKeyId::Ctx);
        assert_eq!(ReceivedLeaf::decode(ctx.encode()).unwrap(), ctx);
    }

    #[test]
    fn decode_refuses_noncanonical_bytes() {
        // timestamp 1_700_000_123 fits a uint32; write it as a uint64.
        let f = active_fields();
        let canonical = wire_bytes(&f);
        let short = mp_uint(f.timestamp);
        let mut long = vec![0xcf];
        long.extend_from_slice(&f.timestamp.to_be_bytes());
        let at = canonical
            .windows(short.len())
            .position(|w| w == short.as_slice())
            .unwrap();
        let mut bytes = canonical[..at].to_vec();
        bytes.extend(&long);
        bytes.extend_from_slice(&canonical[at + short.len()..]);
        assert_eq!(ReceivedLeaf::decode(&bytes), Err(LeafError::NonCanonical));

        let mut trailing = canonical;
        trailing.push(0xc0);
        assert_eq!(
            ReceivedLeaf::decode(&trailing),
            Err(LeafError::NonCanonical)
        );
    }

    #[test]
    fn decode_refuses_unknown_key_id() {
        for key_id in ["#agent", "#foo"] {
            let f = Fields {
                key_id,
                ..active_fields()
            };
            assert_eq!(
                ReceivedLeaf::decode(&wire_bytes(&f)),
                Err(LeafError::UnknownKeyId),
                "{key_id}"
            );
        }
    }

    #[test]
    fn decode_refuses_wrong_length_signature_digest_or_head() {
        // A 64-byte value in the eighth item, the old raw signature, and a
        // 31-byte one are not a 32-byte `signature_digest`.
        for len in [31, 33, 64] {
            let wrong = Fields {
                signature_digest: vec![0; len],
                ..active_fields()
            };
            assert_eq!(
                ReceivedLeaf::decode(&wire_bytes(&wrong)),
                Err(LeafError::Malformed),
                "{len}"
            );
        }
        let long_head = Fields {
            head: vec![0; 33],
            ..active_fields()
        };
        assert_eq!(
            ReceivedLeaf::decode(&wire_bytes(&long_head)),
            Err(LeafError::Malformed)
        );
    }

    #[test]
    fn decode_refuses_actor_outside_text_forms() {
        let upper_hex = format!("ctx-{}", "3C".repeat(32));
        let short_hex = format!("ctx-{}", "3c".repeat(31));
        let not_canonical = identity(0x11).to_string().to_uppercase();
        for actor in [
            upper_hex,
            short_hex,
            not_canonical,
            "did:dht:abc".to_owned(),
        ] {
            let f = Fields {
                actor: actor.clone(),
                ..ctx_fields()
            };
            assert_eq!(
                ReceivedLeaf::decode(&wire_bytes(&f)),
                Err(LeafError::ActorText),
                "{actor}"
            );
        }
    }

    #[test]
    fn decode_refuses_context_actor_on_signed_leaf() {
        let f = Fields {
            key_id: "#active",
            ..ctx_fields()
        };
        assert_eq!(
            ReceivedLeaf::decode(&wire_bytes(&f)),
            Err(LeafError::ContextActorOnSignedLeaf)
        );
    }

    #[test]
    fn decode_refuses_ctx_leaf_with_nonzero_signature_digest_or_head() {
        let signed = Fields {
            signature_digest: vec![0x01; 32],
            ..ctx_fields()
        };
        assert_eq!(
            ReceivedLeaf::decode(&wire_bytes(&signed)),
            Err(LeafError::ContextLeafNotZero {
                field: LeafField::SignatureDigest
            })
        );
        let headed = Fields {
            head: vec![0x01; 32],
            ..ctx_fields()
        };
        assert_eq!(
            ReceivedLeaf::decode(&wire_bytes(&headed)),
            Err(LeafError::ContextLeafNotZero {
                field: LeafField::KeyStateHead
            })
        );
    }

    #[test]
    fn decode_refuses_bytes_outside_the_array_form() {
        assert_eq!(ReceivedLeaf::decode(&[]), Err(LeafError::Malformed));
        let mut eight = wire_bytes(&active_fields());
        eight[0] = 0x98;
        assert_eq!(ReceivedLeaf::decode(&eight), Err(LeafError::Malformed));
    }

    fn inputs() -> ContextLeafInputs {
        let f = active_fields();
        ContextLeafInputs {
            event_type: EventType::MemberJoined,
            actor_did: Actor::Identity(identity(0x11)),
            timestamp: f.timestamp,
            sequence: f.sequence,
            payload: EventPayload { data: f.payload },
            prev_hash: f.prev,
        }
    }

    #[test]
    fn context_leaf_leaf_verifies_by_derivation() {
        let leaf = Event::context_leaf(inputs()).unwrap();
        assert_eq!(leaf.signing_key_id(), SigningKeyId::Ctx);
        assert_eq!(leaf.key_state_head(), &[0u8; 32]);
        assert_eq!(leaf.signature_digest(), &[0u8; 32]);
        let expected_bytes = wire_bytes(&Fields {
            key_id: "#ctx",
            ..active_fields()
        });
        assert_eq!(leaf.encode(), expected_bytes.as_slice());
        let received = || ReceivedLeaf::decode(leaf.encode()).unwrap();
        assert_eq!(received().verify_context_leaf(&inputs()), Ok(leaf.clone()));

        let changed: [(LeafField, ContextLeafInputs); 6] = [
            (
                LeafField::EventType,
                ContextLeafInputs {
                    event_type: EventType::MemberLeft,
                    ..inputs()
                },
            ),
            (
                LeafField::ActorDid,
                ContextLeafInputs {
                    actor_did: Actor::Identity(identity(0x12)),
                    ..inputs()
                },
            ),
            (
                LeafField::Timestamp,
                ContextLeafInputs {
                    timestamp: inputs().timestamp + 1,
                    ..inputs()
                },
            ),
            (
                LeafField::Sequence,
                ContextLeafInputs {
                    sequence: inputs().sequence + 1,
                    ..inputs()
                },
            ),
            (
                LeafField::Payload,
                ContextLeafInputs {
                    payload: EventPayload { data: vec![0x90] },
                    ..inputs()
                },
            ),
            (
                LeafField::PrevHash,
                ContextLeafInputs {
                    prev_hash: [0xa8; 32],
                    ..inputs()
                },
            ),
        ];
        for (field, expected) in &changed {
            assert_eq!(
                received().verify_context_leaf(expected),
                Err(LeafError::Mismatch { field: *field }),
                "{field:?}"
            );
        }

        // A decoded "#active" leaf whose six other fields equal the derived
        // ones is not a context-leaf leaf.
        let active = decode_fields(&active_fields());
        assert_eq!(
            active.verify_context_leaf(&inputs()),
            Err(LeafError::Mismatch {
                field: LeafField::SigningKeyId
            })
        );
    }

    /// A signature field holding the one-byte signature `byte`.
    fn field(byte: u8) -> ScpSignature {
        let mut bytes = vec![0u8; 4732];
        bytes[..3].copy_from_slice(&[0, 1, byte]);
        ScpSignature::decode(&bytes).expect("a one-byte signature field")
    }

    fn member_inputs() -> MemberLeafInputs {
        let f = active_fields();
        MemberLeafInputs {
            event_type: EventType::MemberJoined,
            actor: identity(0x11),
            timestamp: f.timestamp,
            sequence: f.sequence,
            payload: EventPayload { data: f.payload },
            prev_hash: f.prev,
            key_state_head: [0x5a; 32],
        }
    }

    /// A member's leaf names its signature by the SHA-256 of the 4,732-byte
    /// field, its preimage omits that digest, and verification hands the
    /// verifier the whole preimage and the field only when the field is the
    /// one the leaf names.
    #[test]
    fn member_leaf_names_its_signature_field_by_digest() {
        let signed = field(0xaa);
        let leaf = Event::member_leaf(member_inputs(), &signed).unwrap();
        let digest: [u8; 32] = Sha256::digest(signed.as_bytes()).into();
        assert_eq!(leaf.signature_digest(), &digest);
        assert_eq!(
            leaf.preimage(),
            member_leaf_preimage(&member_inputs()).unwrap()
        );
        let mut seen = None;
        let verified = ReceivedLeaf::decode(leaf.encode())
            .unwrap()
            .verify_member_leaf(&signed, |actor, preimage, sig| {
                seen = Some((*actor, preimage.to_vec(), sig.clone()));
                Ok::<(), ()>(())
            })
            .unwrap();
        assert_eq!(verified, leaf);
        assert_eq!(seen, Some((identity(0x11), leaf.preimage(), signed)));

        let mut called = false;
        assert_eq!(
            ReceivedLeaf::decode(leaf.encode())
                .unwrap()
                .verify_member_leaf(&field(0xab), |_, _, _| {
                    called = true;
                    Ok::<(), ()>(())
                }),
            Err(MemberLeafError::DigestMismatch)
        );
        assert!(
            !called,
            "a field the leaf does not name reaches no verifier"
        );
    }

    #[test]
    fn context_leaf_size_within_leaf_bound() {
        // §7.3.1.1 "The leaf bound": a leaf with a 56-byte identifier is at
        // most 221 bytes plus its type name and its payload binary, a "#ctx"
        // leaf 3 bytes less, and a 68-byte `context_id` actor adds 12.
        let name = mp_str("MemberJoined").len();
        let payload = vec![0x5e; 40];
        let binary = mp_bin(&payload).len();
        let widest = |actor_did| ContextLeafInputs {
            event_type: EventType::MemberJoined,
            actor_did,
            timestamp: u64::MAX,
            sequence: u64::MAX,
            payload: EventPayload {
                data: payload.clone(),
            },
            prev_hash: [0xff; 32],
        };
        let identity_leaf = Event::context_leaf(widest(Actor::Identity(identity(0x11)))).unwrap();
        assert_eq!(identity_leaf.encode().len(), 218 + name + binary);
        let context_leaf = Event::context_leaf(widest(Actor::Context([0x3c; 32]))).unwrap();
        assert_eq!(context_leaf.encode().len(), 230 + name + binary);

        let active = decode_fields(&Fields {
            timestamp: u64::MAX,
            sequence: u64::MAX,
            payload: payload.clone(),
            prev: [0xff; 32],
            signature_digest: vec![0x33; 32],
            head: vec![0x5a; 32],
            ..active_fields()
        });
        assert_eq!(active.encode().len(), 221 + name + binary);
    }

    #[test]
    fn verify_context_leaf_reports_fields_in_order() {
        // An "#active" leaf names `signing_key_id` before any of the six
        // derived fields, a timestamp mismatch included.
        let active = decode_fields(&active_fields());
        let later = ContextLeafInputs {
            timestamp: inputs().timestamp + 1,
            ..inputs()
        };
        assert_eq!(
            active.verify_context_leaf(&later),
            Err(LeafError::Mismatch {
                field: LeafField::SigningKeyId
            })
        );
        // Timestamp precedes sequence in §9.5.2 order.
        let leaf = Event::context_leaf(inputs()).unwrap();
        let both = ContextLeafInputs {
            timestamp: inputs().timestamp + 1,
            sequence: inputs().sequence + 1,
            ..inputs()
        };
        assert_eq!(
            ReceivedLeaf::decode(leaf.encode())
                .unwrap()
                .verify_context_leaf(&both),
            Err(LeafError::Mismatch {
                field: LeafField::Timestamp
            })
        );
    }

    #[test]
    fn received_leaf_becomes_event_only_through_verification() {
        // The received leaf reads every field the built one holds, and the
        // derivation check returns the built value itself.
        let leaf = Event::context_leaf(inputs()).unwrap();
        let received = ReceivedLeaf::decode(leaf.encode()).unwrap();
        assert_eq!(received.event_type(), leaf.event_type());
        assert_eq!(received.actor_did(), leaf.actor_did());
        assert_eq!(received.timestamp(), leaf.timestamp());
        assert_eq!(received.sequence(), leaf.sequence());
        assert_eq!(received.payload(), leaf.payload());
        assert_eq!(received.prev_hash(), leaf.prev_hash());
        assert_eq!(received.signature_digest(), leaf.signature_digest());
        assert_eq!(received.signing_key_id(), leaf.signing_key_id());
        assert_eq!(received.key_state_head(), leaf.key_state_head());
        assert_eq!(received.preimage(), leaf.preimage());
        assert_eq!(received.canonical_hash(), leaf.canonical_hash());
        assert_eq!(received.encode(), leaf.encode());
        assert_eq!(received.leaf_hash(), leaf.leaf_hash());
        let verified: Event = received.verify_context_leaf(&inputs()).unwrap();
        assert_eq!(verified, leaf);
    }

    /// The nine fields of `active_fields` as a `MessagePack` map, followed by
    /// an unknown key `"zz"` whose value is `zz`.
    fn map_form_with_unknown(zz: &[u8]) -> Vec<u8> {
        let f = active_fields();
        let mut out = vec![0x8a];
        for (key, value) in [
            ("event_type", mp_str(f.name)),
            ("actor_did", mp_str(&f.actor)),
            ("timestamp", mp_uint(f.timestamp)),
            ("sequence", mp_uint(f.sequence)),
            ("payload", [&[0x91][..], &mp_bin(&f.payload)].concat()),
            ("prev_hash", mp_int_array(&f.prev)),
            ("signature_digest", mp_bin(&f.signature_digest)),
            ("signing_key_id", mp_str(f.key_id)),
            ("key_state_head", mp_bin(&f.head)),
            ("zz", zz.to_vec()),
        ] {
            out.extend(mp_str(key));
            out.extend(value);
        }
        out
    }

    #[test]
    fn decode_refuses_nesting_deeper_than_a_leaf() {
        // A shallow unknown value reaches the canonical comparison, so the
        // depth refusal below is the only thing that changes.
        assert_eq!(
            ReceivedLeaf::decode(&map_form_with_unknown(&[0xc0])),
            Err(LeafError::NonCanonical)
        );
        // 1,023 one-element arrays around nil: within `rmp_serde`'s default
        // depth of 1,024, and deep enough to exhaust a debug-build stack.
        let mut deep = vec![0x91; 1023];
        deep.push(0xc0);
        assert_eq!(
            ReceivedLeaf::decode(&map_form_with_unknown(&deep)),
            Err(LeafError::Malformed)
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn payload_len_refuses_lengths_beyond_u32() {
        let len = usize::try_from(u64::from(u32::MAX) + 1).unwrap();
        assert_eq!(payload_len(len), Err(LeafError::PayloadTooLong { len }));
        assert_eq!(
            payload_len(usize::try_from(u32::MAX).unwrap()),
            Ok(u32::MAX)
        );
    }
}
