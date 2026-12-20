//! The `NodeListRecord`, its entries, and the `0x06` frame it travels in.
//!
//! Sources: `09-security-model.md` §9.6.3 "The record", "The entry", "The fetch";
//! §9.10.12; §9.18.2 `"SCP-NODE-LIST-V1:"` and `"scp:nls:"`; spec 25 §25.27
//! Vector 49.
//!
//! The governor's `#active` signs
//!
//! ```text
//! SHA-256("SCP-NODE-LIST-V1:" ‖ BE32(len(context_id)) ‖ context_id ‖ BE64(sequence)
//!         ‖ governor ‖ signing_key_state_head ‖ SHA-256(JCS(entries)))
//! ```
//!
//! `context_id` is the one variable-length field and carries its BE32 length;
//! the rest are fixed width. A party stores and forwards the record as its
//! RFC 8785 canonical JSON, in which every byte field is lowercase hex.
//!
//! §9.6.3 "The record's JSON" fixes the members: the five fields and
//! `signature`, `sequence` as the decimal string of a `u64`, and every byte
//! field as lowercase hex.
//!
//! The record verifies under one of two classes (§9.6.3, §9.7.1), and
//! [`VerifiedNodeListRecord`] records which: [`NodeListKeyClass::Standing`]
//! under the key the governor's current key state lists `Current` in
//! `#active`, and [`NodeListKeyClass::Attribution`] under the `#active` that
//! was `Current` at `signing_key_state_head`. Both read the key from the
//! governor's validated key-event log, never from a key the caller names.

use scp_crypto::p256::{P256Error, P256PublicKey, SIGNATURE_LEN, verify_prehash_strict};
use scp_did::{DidError, Identifier, NodeEntryUrlError, NodeId, NodeUrl};
use scp_kel::{NodeKeyError, ResolvedState, RetainedChain, node_list_routing_id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::binding::{
    NODE_KEY_LEN, NodeBinding, NodeBindingError, VerifiedNodeBinding, check_binding, node_url_hash,
};
use crate::crypto::anchored_key::{
    AnchoredKey, AnchoredKeyError, KeyStateSource, active_at, current_active,
};
use crate::crypto::canonical::{CanonicalError, CanonicalField, canonical_hash};
use crate::envelope::did_record::MAX_BLOB_SIZE;

/// The §9.18.2 separator of the record preimage.
pub const NODE_LIST_SEPARATOR: &str = "SCP-NODE-LIST-V1:";

/// The `version` byte of a node-list record frame (§9.10.12).
pub const NODE_LIST_FRAME_VERSION: u8 = 6;

/// The frame's fixed prefix: `version` (1) and `governor` (32).
pub const NODE_LIST_FRAME_PREFIX_LEN: usize = 33;

/// The longest `value` a frame carries: `Max blob size − 33` (§9.10.12).
pub const MAX_NODE_LIST_VALUE_LEN: usize = MAX_BLOB_SIZE - NODE_LIST_FRAME_PREFIX_LEN;

/// One listed node (§9.6.3 "The entry").
///
/// Its name is the `NodeId` of
/// `binding.node_key` and its operator is `binding.operator`; it carries no
/// operator or key field of its own, so no two fields can disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeListEntry {
    /// The binding of the node key to its operator.
    pub binding: NodeBinding,
    /// The node's canonical URL.
    pub url: NodeUrl,
    /// True where the node charges nothing for basic protocol operation. No
    /// rule reads it.
    pub free: bool,
}

impl NodeListEntry {
    /// The entry's name, the `NodeId` of `binding.node_key`.
    ///
    /// # Errors
    ///
    /// [`NodeKeyError`] when the node key is not a point on P-256.
    pub fn node_id(&self) -> Result<NodeId, NodeKeyError> {
        self.binding.node_id()
    }
}

/// Why an entry is void (§9.6.3 acceptance step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeListEntryError {
    /// The binding fails one of its two checks.
    #[error("node-list entry binding: {0}")]
    Binding(#[from] NodeBindingError),
    /// `binding.url_hash` is not the SHA-256 of the entry's `url`.
    #[error("node-list entry url_hash does not match the entry's URL")]
    UrlHashMismatch,
}

/// A [`NodeListEntry`] that passed the three checks of §9.6.3 acceptance step
/// 3: the binding's two signatures and `url_hash` over the entry's `url`.
///
/// [`Self::verify`] is the only constructor, and the type has no
/// `Deserialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNodeListEntry {
    binding: VerifiedNodeBinding,
    url: NodeUrl,
    free: bool,
}

impl VerifiedNodeListEntry {
    /// Checks that `binding.url_hash` is the SHA-256 of `url`, so a binding
    /// signed for one URL cannot be listed under another, then verifies the
    /// binding under the operator's `#active` at `binding.key_state_head` on
    /// `operator`, the [`ResolvedState`] a party's resolution of
    /// `binding.operator` accepted (see [`VerifiedNodeBinding::verify`]). A
    /// validating store admits an entry through
    /// [`AdmittedNodeListEntry::admit`] instead.
    ///
    /// # Errors
    ///
    /// [`NodeListEntryError::UrlHashMismatch`] or
    /// [`NodeListEntryError::Binding`].
    pub fn verify(
        entry: NodeListEntry,
        operator: &ResolvedState,
    ) -> Result<Self, NodeListEntryError> {
        check_url_hash(&entry)?;
        Ok(Self {
            binding: VerifiedNodeBinding::verify(entry.binding, operator)?,
            url: entry.url,
            free: entry.free,
        })
    }

    /// The verified binding.
    #[must_use]
    pub const fn binding(&self) -> &VerifiedNodeBinding {
        &self.binding
    }

    /// The node's canonical URL, which `binding.url_hash` commits to.
    #[must_use]
    pub const fn url(&self) -> &NodeUrl {
        &self.url
    }

    /// True where the node charges nothing for basic protocol operation.
    #[must_use]
    pub const fn free(&self) -> bool {
        self.free
    }
}

/// §9.6.3 acceptance step 3's URL check: `binding.url_hash` is the SHA-256
/// of the entry's `url`, so a binding signed for one URL is not listed under
/// another.
fn check_url_hash(entry: &NodeListEntry) -> Result<(), NodeListEntryError> {
    if node_url_hash(&entry.url) == entry.binding.url_hash {
        Ok(())
    } else {
        Err(NodeListEntryError::UrlHashMismatch)
    }
}

/// A [`NodeListEntry`] a validating store admitted (§9.10.12).
///
/// The store ran the three checks of §9.6.3 acceptance step 3, with the
/// operator's key read from a chain it retains under §9.7.4.2 R9
/// (`03-identity.md` §3.10.10).
///
/// It carries the node key and `NodeId` a store's conflict-statement
/// admission reads, and never a [`VerifiedNodeBinding`] or a
/// [`VerifiedNodeListEntry`], so no party consumer accepts a value a store
/// verified:
///
/// ```compile_fail,E0599
/// fn leak(
///     admitted: &scp_protocol::node::AdmittedNodeListEntry,
/// ) -> &scp_protocol::node::VerifiedNodeBinding {
///     admitted.binding()
/// }
/// ```
///
/// ```compile_fail,E0308
/// fn leak(
///     admitted: scp_protocol::node::AdmittedNodeListEntry,
/// ) -> scp_protocol::node::VerifiedNodeListEntry {
///     admitted
/// }
/// ```
///
/// A party's verifier refuses the store's chain:
///
/// ```compile_fail,E0308
/// fn verify(
///     entry: scp_protocol::node::NodeListEntry,
///     held: &scp_kel::RetainedChain,
/// ) -> bool {
///     scp_protocol::node::VerifiedNodeListEntry::verify(entry, held).is_ok()
/// }
/// ```
///
/// The positive control admits under the store's chain:
///
/// ```
/// fn admit(
///     entry: &scp_protocol::node::NodeListEntry,
///     held: &scp_kel::RetainedChain,
/// ) -> Option<scp_did::NodeId> {
///     scp_protocol::node::AdmittedNodeListEntry::admit(entry, held)
///         .ok()
///         .map(|admitted| *admitted.node_id())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedNodeListEntry {
    operator: Identifier,
    node_key: P256PublicKey,
    node_id: NodeId,
}

impl AdmittedNodeListEntry {
    /// The checks of [`VerifiedNodeListEntry::verify`], with the operator's
    /// `#active` at `binding.key_state_head` read from `operator`, a chain of
    /// `binding.operator` the store retains.
    ///
    /// # Errors
    ///
    /// [`NodeListEntryError::UrlHashMismatch`] or
    /// [`NodeListEntryError::Binding`].
    pub fn admit(
        entry: &NodeListEntry,
        operator: &RetainedChain,
    ) -> Result<Self, NodeListEntryError> {
        check_url_hash(entry)?;
        let (node_key, node_id) = check_binding(&entry.binding, operator)?;
        Ok(Self {
            operator: entry.binding.operator,
            node_key,
            node_id,
        })
    }

    /// The operator identity the binding names.
    #[must_use]
    pub const fn operator(&self) -> &Identifier {
        &self.operator
    }

    /// The node key, decoded and checked.
    #[must_use]
    pub const fn node_key(&self) -> &P256PublicKey {
        &self.node_key
    }

    /// The `NodeId` of the node key.
    #[must_use]
    pub const fn node_id(&self) -> &NodeId {
        &self.node_id
    }
}

/// One governor-signed node list (§9.6.3 "The record").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeListRecord {
    /// The node-list context's identifier.
    pub context_id: String,
    /// 1 on the first record, one higher on each later record.
    pub sequence: u64,
    /// The governor that signed.
    pub governor: Identifier,
    /// The §9.5.1 preimage digest of the governor's latest state-carrying
    /// event at or before the moment it signed.
    pub signing_key_state_head: [u8; 32],
    /// The entries in the governor's order.
    pub entries: Vec<NodeListEntry>,
    /// The governor's `#active` signature over the preimage.
    pub signature: [u8; SIGNATURE_LEN],
}

/// Why a record, or its canonical JSON, is refused.
///
/// No variant carries text from the input, so an error never echoes the
/// bytes a peer sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeListError {
    /// The bytes are not the JSON of a `NodeListRecord`: `serde_json`'s
    /// category of the failure and the 1-based line and column it found.
    #[error("node-list record JSON {category:?} error at line {line} column {column}")]
    Json {
        /// What kind of failure `serde_json` met.
        category: serde_json::error::Category,
        /// The line of the failure.
        line: usize,
        /// The column of the failure.
        column: usize,
    },
    /// The record did not encode as RFC 8785 JSON.
    #[error("node-list record does not encode as RFC 8785 JSON")]
    Encode,
    /// The bytes parse, but they are not the record's RFC 8785 canonical
    /// form: whitespace, member order, uppercase hex, a leading zero, or a
    /// non-canonical URL.
    #[error("node-list record is not in RFC 8785 canonical form")]
    NotCanonical,
    /// A hex member has the wrong length or a non-hex character.
    #[error("node-list record member {0} is not lowercase hex of the right length")]
    BadHex(&'static str),
    /// `sequence` is not a decimal `u64`.
    #[error("node-list record sequence is not a decimal u64")]
    BadSequence,
    /// `sequence` is 0; the first record carries 1.
    #[error("node-list record sequence is 0")]
    ZeroSequence,
    /// `context_id` is empty.
    #[error("node-list record context_id is empty")]
    EmptyContextId,
    /// An entry's `url` has no canonical form ending in `/scp/v1`; the
    /// reason, where the URL check named one.
    #[error("node-list entry URL is not a node URL: {0:?}")]
    BadUrl(Option<NodeEntryUrlError>),
    /// The canonical JSON is longer than a frame's `value` can carry.
    #[error("node-list record JSON is {0} bytes, more than a frame carries")]
    TooLarge(usize),
    /// The preimage could not be encoded.
    #[error("node-list record preimage: {0}")]
    Preimage(#[from] CanonicalError),
    /// The governor signature does not verify.
    #[error("node-list record signature: {0}")]
    Signature(P256Error),
    /// The governor key the class names could not be read from the
    /// key-event log handed in.
    #[error("node-list record governor key: {0}")]
    GovernorKey(AnchoredKeyError),
    /// The attribution class read the governor's `#active` at
    /// `signing_key_state_head`, and the governor's chain lists that key
    /// `Compromised{from}`. A node-list verifier holds no first-seen
    /// record, so it attributes nothing under such a key (§9.6.3 "The
    /// record", §9.7.1 log-anchored row).
    #[error("node-list record governor key is Compromised from {from}")]
    GovernorKeyCompromised {
        /// The position the `Compromised` entry names.
        from: u64,
    },
}

// The JSON shape. Member order here is irrelevant: `crate::jcs` sorts members
// by RFC 8785's rule.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBinding {
    operator: String,
    node_key: String,
    url_hash: String,
    key_state_head: String,
    operator_sig: String,
    possession_sig: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEntry {
    binding: WireBinding,
    url: String,
    free: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRecord {
    context_id: String,
    sequence: String,
    governor: String,
    signing_key_state_head: String,
    entries: Vec<WireEntry>,
    signature: String,
}

fn wire_entry(entry: &NodeListEntry) -> WireEntry {
    let b = &entry.binding;
    WireEntry {
        binding: WireBinding {
            operator: hex::encode(b.operator.as_bytes()),
            node_key: hex::encode(b.node_key),
            url_hash: hex::encode(b.url_hash),
            key_state_head: hex::encode(b.key_state_head),
            operator_sig: hex::encode(b.operator_sig),
            possession_sig: hex::encode(b.possession_sig),
        },
        url: entry.url.as_str().to_owned(),
        free: entry.free,
    }
}

fn from_hex<const N: usize>(member: &'static str, s: &str) -> Result<[u8; N], NodeListError> {
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| NodeListError::BadHex(member))?;
    Ok(out)
}

fn entry_from_wire(wire: WireEntry) -> Result<NodeListEntry, NodeListError> {
    let b = wire.binding;
    Ok(NodeListEntry {
        binding: NodeBinding {
            operator: Identifier::from_bytes(from_hex("operator", &b.operator)?),
            node_key: from_hex::<NODE_KEY_LEN>("node_key", &b.node_key)?,
            url_hash: from_hex("url_hash", &b.url_hash)?,
            key_state_head: from_hex("key_state_head", &b.key_state_head)?,
            operator_sig: from_hex("operator_sig", &b.operator_sig)?,
            possession_sig: from_hex("possession_sig", &b.possession_sig)?,
        },
        url: NodeUrl::new(&wire.url).map_err(|e| match e {
            DidError::InvalidNodeUrl { reason, .. } => NodeListError::BadUrl(Some(reason)),
            _ => NodeListError::BadUrl(None),
        })?,
        free: wire.free,
    })
}

/// The RFC 8785 canonical JSON of an entry array, whose SHA-256 the record
/// preimage carries.
///
/// # Errors
///
/// [`NodeListError::Encode`] when serialization fails.
pub fn entries_canonical_json(entries: &[NodeListEntry]) -> Result<Vec<u8>, NodeListError> {
    let wire: Vec<WireEntry> = entries.iter().map(wire_entry).collect();
    crate::jcs::to_vec(&wire, crate::jcs::IntegerBound::Exact).map_err(|_| NodeListError::Encode)
}

impl NodeListRecord {
    /// The digest the governor's `#active` signs.
    ///
    /// # Errors
    ///
    /// [`NodeListError::Encode`] when the entries do not serialize, or
    /// [`NodeListError::Preimage`] when `context_id` exceeds a BE32 length.
    pub fn signing_digest(
        context_id: &str,
        sequence: u64,
        governor: &Identifier,
        signing_key_state_head: &[u8; 32],
        entries: &[NodeListEntry],
    ) -> Result<[u8; 32], NodeListError> {
        let entries_digest: [u8; 32] = Sha256::digest(entries_canonical_json(entries)?).into();
        Ok(canonical_hash(
            NODE_LIST_SEPARATOR,
            &[
                CanonicalField::VarBytes(context_id.as_bytes()),
                CanonicalField::U64(sequence),
                CanonicalField::Fixed32(governor.as_bytes()),
                CanonicalField::Fixed32(signing_key_state_head),
                CanonicalField::Fixed32(&entries_digest),
            ],
        )?)
    }

    /// The digest over this record's five fields.
    ///
    /// # Errors
    ///
    /// As [`Self::signing_digest`].
    pub fn digest(&self) -> Result<[u8; 32], NodeListError> {
        Self::signing_digest(
            &self.context_id,
            self.sequence,
            &self.governor,
            &self.signing_key_state_head,
            &self.entries,
        )
    }

    /// The record's RFC 8785 canonical JSON, the form a party stores and
    /// forwards and `FallbackConfirmation.list_record` carries (§9.7.1).
    ///
    /// Both directions refuse the same records: [`Self::from_canonical_json`]
    /// reaches these checks through this function.
    ///
    /// # Errors
    ///
    /// [`NodeListError::EmptyContextId`], [`NodeListError::ZeroSequence`],
    /// [`NodeListError::Encode`] when serialization fails, or
    /// [`NodeListError::TooLarge`] when the JSON exceeds a frame's `value`.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, NodeListError> {
        if self.context_id.is_empty() {
            return Err(NodeListError::EmptyContextId);
        }
        if self.sequence == 0 {
            return Err(NodeListError::ZeroSequence);
        }
        let wire = WireRecord {
            context_id: self.context_id.clone(),
            sequence: self.sequence.to_string(),
            governor: hex::encode(self.governor.as_bytes()),
            signing_key_state_head: hex::encode(self.signing_key_state_head),
            entries: self.entries.iter().map(wire_entry).collect(),
            signature: hex::encode(self.signature),
        };
        let bytes = crate::jcs::to_vec(&wire, crate::jcs::IntegerBound::Exact)
            .map_err(|_| NodeListError::Encode)?;
        if bytes.len() > MAX_NODE_LIST_VALUE_LEN {
            return Err(NodeListError::TooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    /// Reads a record from its canonical JSON and refuses any other spelling
    /// of it: the bytes must equal the canonical JSON of the record they
    /// parse to. This checks the form only; [`VerifiedNodeListRecord::verify`]
    /// checks the signature.
    ///
    /// # Errors
    ///
    /// [`NodeListError`] for oversized input, a parse failure, a bad member,
    /// a zero sequence or an empty `context_id`, or a non-canonical spelling.
    pub fn from_canonical_json(bytes: &[u8]) -> Result<Self, NodeListError> {
        if bytes.len() > MAX_NODE_LIST_VALUE_LEN {
            return Err(NodeListError::TooLarge(bytes.len()));
        }
        let wire: WireRecord = serde_json::from_slice(bytes).map_err(|e| NodeListError::Json {
            category: e.classify(),
            line: e.line(),
            column: e.column(),
        })?;
        let sequence: u64 = wire
            .sequence
            .parse()
            .map_err(|_| NodeListError::BadSequence)?;
        let record = Self {
            context_id: wire.context_id,
            sequence,
            governor: Identifier::from_bytes(from_hex("governor", &wire.governor)?),
            signing_key_state_head: from_hex(
                "signing_key_state_head",
                &wire.signing_key_state_head,
            )?,
            entries: wire
                .entries
                .into_iter()
                .map(entry_from_wire)
                .collect::<Result<_, _>>()?,
            signature: from_hex("signature", &wire.signature)?,
        };
        if record.to_canonical_json()? != bytes {
            return Err(NodeListError::NotCanonical);
        }
        Ok(record)
    }
}

/// The key class a record's signature verifies under (§9.6.3, §9.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeListKeyClass {
    /// Current-key: the key the governor's current key state lists
    /// `Current` in `#active`. Only a record verified under this class gives
    /// its entries standing.
    Standing,
    /// Log-anchored: the governor's `#active` that was `Current` at
    /// `signing_key_state_head`, with §9.7.1's first-seen rule deciding where
    /// the governor later marks that key `Compromised`. A record verified
    /// under this class attributes its bindings and gives no standing.
    Attribution,
}

/// A [`NodeListRecord`] whose governor signature verified, with the class and
/// the governor key it verified under.
///
/// [`Self::verify`] is the only constructor, and the type has no
/// `Deserialize`. The entries are not verified here: each entry's operator
/// key is resolved separately, through [`VerifiedNodeListEntry::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNodeListRecord {
    record: NodeListRecord,
    class: NodeListKeyClass,
    signing_key: P256PublicKey,
}

impl VerifiedNodeListRecord {
    /// Verifies `record`'s signature strictly under the governor key `class`
    /// names, read from `governor`, the [`ResolvedState`] a party's
    /// resolution of `record.governor` accepted (`03-identity.md` §3.10.10).
    /// A validating store admits a record through
    /// [`AdmittedNodeListRecord::admit`] instead. The key is the `#active` at
    /// the chain's head for
    /// [`NodeListKeyClass::Standing`], and the `#active` at
    /// `signing_key_state_head` for [`NodeListKeyClass::Attribution`].
    ///
    /// # Errors
    ///
    /// [`NodeListError::GovernorKey`] when `governor` is another identity's
    /// or its chain does not hold `signing_key_state_head`,
    /// [`NodeListError::Signature`] when the signature fails, or a digest
    /// error.
    pub fn verify(
        record: NodeListRecord,
        class: NodeListKeyClass,
        governor: &ResolvedState,
    ) -> Result<Self, NodeListError> {
        let governor_active = match class {
            NodeListKeyClass::Standing => {
                current_active(governor, &record.governor).map_err(NodeListError::GovernorKey)?
            }
            NodeListKeyClass::Attribution => attribution_key(governor, &record)?,
        };
        check_record_signature(&record, &governor_active)?;
        Ok(Self {
            record,
            class,
            signing_key: governor_active,
        })
    }

    /// Borrows the record this value verified.
    #[must_use]
    pub const fn record(&self) -> &NodeListRecord {
        &self.record
    }

    /// The class the signature verified under.
    #[must_use]
    pub const fn class(&self) -> NodeListKeyClass {
        self.class
    }

    /// The governor key the signature verified under: the `#active` that
    /// [`Self::class`] names, read from the key state [`Self::verify`] took.
    #[must_use]
    pub const fn signing_key(&self) -> &P256PublicKey {
        &self.signing_key
    }

    /// Returns the record this value verified, dropping the verified marker.
    #[must_use]
    pub fn into_record(self) -> NodeListRecord {
        self.record
    }
}

/// The governor signature over `record`'s preimage, strict.
fn check_record_signature(
    record: &NodeListRecord,
    governor_active: &P256PublicKey,
) -> Result<(), NodeListError> {
    verify_prehash_strict(governor_active, &record.digest()?, &record.signature)
        .map_err(NodeListError::Signature)
}

/// A [`NodeListRecord`] a validating store admitted (§9.10.12).
///
/// Its governor signature verifies under the `#active` that was `Current` at
/// `signing_key_state_head` on a governor chain the store retains under
/// §9.7.4.2 R9 (`03-identity.md` §3.10.10), the log-anchored class.
///
/// It is not a [`VerifiedNodeListRecord`] and converts into none, so no party
/// consumer accepts a record a store verified:
///
/// ```compile_fail,E0308
/// fn leak(
///     admitted: scp_protocol::node::AdmittedNodeListRecord,
/// ) -> scp_protocol::node::VerifiedNodeListRecord {
///     admitted
/// }
/// ```
///
/// A party's verifier refuses the store's chain:
///
/// ```compile_fail,E0308
/// fn verify(
///     record: scp_protocol::node::NodeListRecord,
///     held: &scp_kel::RetainedChain,
/// ) -> bool {
///     scp_protocol::node::VerifiedNodeListRecord::verify(
///         record,
///         scp_protocol::node::NodeListKeyClass::Attribution,
///         held,
///     )
///     .is_ok()
/// }
/// ```
///
/// and the store's entry point refuses a party's resolution:
///
/// ```compile_fail,E0308
/// fn admit(
///     record: scp_protocol::node::NodeListRecord,
///     resolved: &scp_kel::ResolvedState,
/// ) -> bool {
///     scp_protocol::node::AdmittedNodeListRecord::admit(record, resolved).is_ok()
/// }
/// ```
///
/// The positive controls:
///
/// ```
/// fn admit(
///     record: scp_protocol::node::NodeListRecord,
///     held: &scp_kel::RetainedChain,
/// ) -> bool {
///     scp_protocol::node::AdmittedNodeListRecord::admit(record, held).is_ok()
/// }
/// fn verify(
///     record: scp_protocol::node::NodeListRecord,
///     resolved: &scp_kel::ResolvedState,
/// ) -> bool {
///     scp_protocol::node::VerifiedNodeListRecord::verify(
///         record,
///         scp_protocol::node::NodeListKeyClass::Attribution,
///         resolved,
///     )
///     .is_ok()
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedNodeListRecord {
    record: NodeListRecord,
    signing_key: P256PublicKey,
}

/// The governor's `#active` at the record's `signing_key_state_head` on
/// `governor`, refused when the chain lists it `Compromised`, because a
/// node-list verifier holds no first-seen record (§9.7.1).
fn attribution_key(
    governor: &impl KeyStateSource,
    record: &NodeListRecord,
) -> Result<P256PublicKey, NodeListError> {
    match active_at(governor, &record.governor, &record.signing_key_state_head)
        .map_err(NodeListError::GovernorKey)?
    {
        AnchoredKey::Uncompromised(key) => Ok(key),
        AnchoredKey::Compromised { from, .. } => {
            Err(NodeListError::GovernorKeyCompromised { from })
        }
    }
}

impl AdmittedNodeListRecord {
    /// Verifies `record`'s signature strictly under the governor's `#active`
    /// at `signing_key_state_head` on `governor`, a chain of
    /// `record.governor` the store retains.
    ///
    /// # Errors
    ///
    /// [`NodeListError::GovernorKey`] when `governor` is another identity's
    /// or its chain does not hold `signing_key_state_head`,
    /// [`NodeListError::Signature`] when the signature fails, or a digest
    /// error.
    pub fn admit(record: NodeListRecord, governor: &RetainedChain) -> Result<Self, NodeListError> {
        let signing_key = attribution_key(governor, &record)?;
        check_record_signature(&record, &signing_key)?;
        Ok(Self {
            record,
            signing_key,
        })
    }

    /// Borrows the record this value admitted.
    #[must_use]
    pub const fn record(&self) -> &NodeListRecord {
        &self.record
    }

    /// The governor key the signature verified under.
    #[must_use]
    pub const fn signing_key(&self) -> &P256PublicKey {
        &self.signing_key
    }

    /// Returns the record this value admitted.
    #[must_use]
    pub fn into_record(self) -> NodeListRecord {
        self.record
    }
}

/// Why a node-list frame, or a PUBLISH carrying one, is refused (§9.10.12).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeListFrameError {
    /// The first byte is not `0x06`; it is read before any other byte.
    #[error("node-list frame version {0}, expected 6")]
    WrongVersion(u8),
    /// The frame is shorter than its 33-byte fixed prefix.
    #[error("node-list frame is {0} bytes, shorter than the 33-byte prefix")]
    TooShort(usize),
    /// `value` is longer than `Max blob size − 33`.
    #[error("node-list frame value is {0} bytes, more than 262111")]
    ValueTooLarge(usize),
    /// `value` is not the canonical JSON of a `NodeListRecord`.
    #[error("node-list frame value: {0}")]
    Record(#[from] NodeListError),
    /// The frame's `governor` differs from the record's.
    #[error("node-list frame governor differs from the record's governor")]
    GovernorMismatch,
    /// The PUBLISH routing id is not `SHA-256("scp:nls:" ‖ context_id)` over
    /// the record's `context_id`.
    #[error("node-list PUBLISH routing id does not derive from the record's context_id")]
    RoutingIdMismatch,
}

/// The frame bytes: `0x06 ‖ governor ‖ canonical JSON`.
///
/// # Errors
///
/// [`NodeListFrameError::Record`] when the record does not encode or exceeds
/// a frame's `value`.
pub fn encode_node_list_frame(record: &NodeListRecord) -> Result<Vec<u8>, NodeListFrameError> {
    let value = record.to_canonical_json()?;
    let mut out = Vec::with_capacity(NODE_LIST_FRAME_PREFIX_LEN + value.len());
    out.push(NODE_LIST_FRAME_VERSION);
    out.extend_from_slice(record.governor.as_bytes());
    out.extend_from_slice(&value);
    Ok(out)
}

/// Decodes a frame under §9.10.12's rules.
///
/// The rules run in order: version first, then the 33-byte prefix, the `value` bound, the canonical record JSON, and the
/// `governor` agreement. The record's signature is not checked here.
///
/// # Errors
///
/// [`NodeListFrameError`] names the first rule the bytes break.
pub fn decode_node_list_frame(bytes: &[u8]) -> Result<NodeListRecord, NodeListFrameError> {
    match bytes.first() {
        Some(&NODE_LIST_FRAME_VERSION) => {}
        Some(&other) => return Err(NodeListFrameError::WrongVersion(other)),
        None => return Err(NodeListFrameError::TooShort(0)),
    }
    if bytes.len() < NODE_LIST_FRAME_PREFIX_LEN {
        return Err(NodeListFrameError::TooShort(bytes.len()));
    }
    let (prefix, value) = bytes.split_at(NODE_LIST_FRAME_PREFIX_LEN);
    if value.len() > MAX_NODE_LIST_VALUE_LEN {
        return Err(NodeListFrameError::ValueTooLarge(value.len()));
    }
    let record = NodeListRecord::from_canonical_json(value)?;
    if prefix[1..] != record.governor.as_bytes()[..] {
        return Err(NodeListFrameError::GovernorMismatch);
    }
    Ok(record)
}

/// The structural admission of a PUBLISH at a `scp:nls:` routing id (§9.10.12).
///
/// It checks that the blob decodes as a node-list frame and that `routing_id`
/// derives from the record's `context_id`. The PUBLISH's lifetime is no input:
/// `scp_relay_client::BlobLifetime` refuses both keys, neither key and
/// `retain: false` on decode, and only a `Retained` PUBLISH reaches a store.
///
/// The node's remaining admission steps read key state and configuration this
/// function does not hold: the caller checks the record's (`context_id`,
/// `governor`) pair against its node-list pointers and runs
/// [`AdmittedNodeListRecord::admit`] on a governor chain it retains.
///
/// # Errors
///
/// [`NodeListFrameError`] names the first rule the PUBLISH breaks.
pub fn check_node_list_publish(
    routing_id: &[u8; 32],
    blob: &[u8],
) -> Result<NodeListRecord, NodeListFrameError> {
    let record = decode_node_list_frame(blob)?;
    if node_list_routing_id(&record.context_id) != *routing_id {
        return Err(NodeListFrameError::RoutingIdMismatch);
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use scp_crypto::p256::{P256SecretKey, sign_prehash_rfc6979};

    use super::super::binding::tests::{
        Identity, TestResult, incept, key, operator, signed_binding,
    };
    use super::*;

    /// The governor identity of these tests: root `key(0x39)`, `#active`
    /// `key(9)`.
    fn governor() -> TestResult<Identity> {
        incept(0x39, 9, 0x3b)
    }

    /// An entry whose binding [`operator`] signs with its `#active`.
    fn entry(node_seed: u8, url: &str, free: bool) -> TestResult<NodeListEntry> {
        let url = NodeUrl::new(url)?;
        Ok(NodeListEntry {
            binding: signed_binding(&operator()?, &key(1), &key(node_seed), &url)?,
            url,
            free,
        })
    }

    /// A record of `governor` at its current head, signed by `signer`.
    fn record_of(governor: &Identity, signer: &P256SecretKey) -> TestResult<NodeListRecord> {
        let entries = vec![
            entry(2, "wss://a.example.com/scp/v1", true)?,
            entry(3, "wss://b.example.com/scp/v1", false)?,
        ];
        let digest = NodeListRecord::signing_digest(
            "node-list",
            1,
            &governor.identifier,
            &governor.head,
            &entries,
        )?;
        Ok(NodeListRecord {
            context_id: "node-list".to_owned(),
            sequence: 1,
            governor: governor.identifier,
            signing_key_state_head: governor.head,
            entries,
            signature: sign_prehash_rfc6979(signer, &digest)?,
        })
    }

    /// A record of [`governor`] signed by `signer`.
    fn signed_record(signer: &P256SecretKey) -> TestResult<NodeListRecord> {
        record_of(&governor()?, signer)
    }

    #[test]
    fn a_record_round_trips_through_canonical_json_and_verifies() -> TestResult {
        let record = signed_record(&key(9))?;
        let json = record.to_canonical_json()?;
        let back = NodeListRecord::from_canonical_json(&json)?;
        assert_eq!(back, record);
        let verified = VerifiedNodeListRecord::verify(
            back.clone(),
            NodeListKeyClass::Standing,
            &governor()?.resolved()?,
        )?;
        assert_eq!(verified.class(), NodeListKeyClass::Standing);
        assert_eq!(verified.record(), &back);
        for entry in &back.entries {
            let checked = VerifiedNodeListEntry::verify(entry.clone(), &operator()?.resolved()?)?;
            assert_eq!(checked.binding().binding(), &entry.binding);
            assert_eq!(checked.url(), &entry.url);
        }
        let text = std::str::from_utf8(&json)?;
        assert!(text.starts_with(r#"{"context_id":"node-list","entries":[{"binding":{"#));
        assert!(text.contains(r#""sequence":"1""#));
        Ok(())
    }

    #[test]
    fn the_preimage_carries_the_context_id_length() -> TestResult {
        let record = signed_record(&key(9))?;
        let entries_digest: [u8; 32] =
            Sha256::digest(entries_canonical_json(&record.entries)?).into();
        let mut preimage = b"SCP-NODE-LIST-V1:".to_vec();
        preimage.extend_from_slice(&9u32.to_be_bytes());
        preimage.extend_from_slice(b"node-list");
        preimage.extend_from_slice(&1u64.to_be_bytes());
        preimage.extend_from_slice(governor()?.identifier.as_bytes());
        preimage.extend_from_slice(&governor()?.head);
        preimage.extend_from_slice(&entries_digest);
        let expected: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(record.digest()?, expected);
        Ok(())
    }

    /// A change to each of the five signed fields, and to the signature,
    /// makes the record refused: `governor` and `signing_key_state_head` at
    /// the key read, the rest at the signature.
    #[test]
    fn a_change_in_each_record_field_is_refused() -> TestResult {
        let resolved = governor()?.resolved()?;
        let good = signed_record(&key(9))?;
        let verdict = |r: &NodeListRecord| {
            VerifiedNodeListRecord::verify(r.clone(), NodeListKeyClass::Attribution, &resolved)
                .map(|_| ())
        };
        let refused = |r: &NodeListRecord| matches!(verdict(r), Err(NodeListError::Signature(_)));

        let mut r = good.clone();
        r.context_id.push('x');
        assert!(refused(&r), "context_id");

        let mut r = good.clone();
        r.sequence = 2;
        assert!(refused(&r), "sequence");

        let mut r = good.clone();
        let mut g = *r.governor.as_bytes();
        g[0] ^= 1;
        r.governor = Identifier::from_bytes(g);
        assert_eq!(
            verdict(&r),
            Err(NodeListError::GovernorKey(
                AnchoredKeyError::IdentityMismatch
            )),
            "governor"
        );

        let mut r = good.clone();
        r.signing_key_state_head[0] ^= 1;
        assert_eq!(
            verdict(&r),
            Err(NodeListError::GovernorKey(AnchoredKeyError::HeadNotOnChain)),
            "signing_key_state_head"
        );

        let mut r = good.clone();
        r.entries[1].free = true;
        assert!(refused(&r), "entries");

        let mut r = good.clone();
        r.entries.swap(0, 1);
        assert!(refused(&r), "entry order");

        let mut r = good;
        r.signature[3] ^= 1;
        assert!(refused(&r), "signature");
        Ok(())
    }

    #[test]
    fn an_entry_listed_under_another_url_is_refused() -> TestResult {
        let mut e = entry(2, "wss://a.example.com/scp/v1", true)?;
        e.url = NodeUrl::new("wss://c.example.com/scp/v1")?;
        assert_eq!(
            VerifiedNodeListEntry::verify(e, &operator()?.resolved()?),
            Err(NodeListEntryError::UrlHashMismatch)
        );
        Ok(())
    }

    #[test]
    fn a_non_canonical_spelling_is_refused() -> TestResult {
        let json = signed_record(&key(9))?.to_canonical_json()?;
        let text = String::from_utf8(json)?;

        let spaced = text.replacen(':', ": ", 1);
        assert_eq!(
            NodeListRecord::from_canonical_json(spaced.as_bytes()),
            Err(NodeListError::NotCanonical)
        );
        let governor_hex = hex::encode(governor()?.identifier.as_bytes());
        let upper = text.replacen(&governor_hex, &governor_hex.to_uppercase(), 1);
        assert_ne!(upper, text);
        assert!(NodeListRecord::from_canonical_json(upper.as_bytes()).is_err());
        let padded = text.replacen(r#""sequence":"1""#, r#""sequence":"01""#, 1);
        assert_eq!(
            NodeListRecord::from_canonical_json(padded.as_bytes()),
            Err(NodeListError::NotCanonical)
        );
        let numeric = text.replacen(r#""sequence":"1""#, r#""sequence":1"#, 1);
        assert!(matches!(
            NodeListRecord::from_canonical_json(numeric.as_bytes()),
            Err(NodeListError::Json { .. })
        ));
        let zero = text.replacen(r#""sequence":"1""#, r#""sequence":"0""#, 1);
        assert_eq!(
            NodeListRecord::from_canonical_json(zero.as_bytes()),
            Err(NodeListError::ZeroSequence)
        );
        let extra = text.replacen('{', r#"{"a":1,"#, 1);
        assert!(matches!(
            NodeListRecord::from_canonical_json(extra.as_bytes()),
            Err(NodeListError::Json { .. })
        ));
        Ok(())
    }

    #[test]
    fn a_sequence_above_two_to_the_53_round_trips() -> TestResult {
        let mut record = signed_record(&key(9))?;
        record.sequence = u64::MAX;
        let json = record.to_canonical_json()?;
        assert_eq!(NodeListRecord::from_canonical_json(&json)?, record);
        Ok(())
    }

    #[test]
    fn an_entry_with_a_bad_binding_is_void() -> TestResult {
        let op = operator()?;
        let url = NodeUrl::new("wss://a.example.com/scp/v1")?;
        let e = NodeListEntry {
            binding: signed_binding(&op, &key(4), &key(2), &url)?,
            url,
            free: true,
        };
        assert!(matches!(
            VerifiedNodeListEntry::verify(e, &op.resolved()?),
            Err(NodeListEntryError::Binding(
                NodeBindingError::OperatorSignature(_)
            ))
        ));
        Ok(())
    }

    /// The governor rotates `#active` after signing. Attribution reads the
    /// key at `signing_key_state_head` and Standing the key at the chain's
    /// head, so the old record attributes and gives no standing, and a record
    /// the new key signs at the old head gives standing and does not
    /// attribute.
    #[test]
    fn each_class_reads_its_own_governor_key() -> TestResult {
        let old = governor()?;
        let by_old_key = record_of(&old, &key(9))?;
        let by_new_key = record_of(&old, &key(10))?;
        let resolved = old.rotate(10)?.resolved()?;
        let verdict = |r: &NodeListRecord, class| {
            VerifiedNodeListRecord::verify(r.clone(), class, &resolved).map(|v| v.class())
        };
        let failed = Err(NodeListError::Signature(P256Error::VerificationFailed));
        assert_eq!(
            verdict(&by_old_key, NodeListKeyClass::Attribution),
            Ok(NodeListKeyClass::Attribution)
        );
        assert_eq!(verdict(&by_old_key, NodeListKeyClass::Standing), failed);
        assert_eq!(verdict(&by_new_key, NodeListKeyClass::Attribution), failed);
        assert_eq!(
            verdict(&by_new_key, NodeListKeyClass::Standing),
            Ok(NodeListKeyClass::Standing)
        );
        // Each verified value carries the key its class read.
        let signer = |r: &NodeListRecord, class| {
            VerifiedNodeListRecord::verify(r.clone(), class, &resolved).map(|v| *v.signing_key())
        };
        assert_eq!(
            signer(&by_old_key, NodeListKeyClass::Attribution),
            Ok(key(9).public_key())
        );
        assert_eq!(
            signer(&by_new_key, NodeListKeyClass::Standing),
            Ok(key(10).public_key())
        );
        assert_eq!(
            VerifiedNodeListRecord::verify(
                by_old_key,
                NodeListKeyClass::Standing,
                &operator()?.resolved()?
            )
            .map(|_| ()),
            Err(NodeListError::GovernorKey(
                AnchoredKeyError::IdentityMismatch
            ))
        );
        Ok(())
    }

    /// An empty `context_id` or a zero `sequence` is refused in both
    /// directions, by the one check `to_canonical_json` runs.
    #[test]
    fn an_empty_context_id_and_a_zero_sequence_are_refused_both_ways() -> TestResult {
        let good = signed_record(&key(9))?;
        let text = String::from_utf8(good.to_canonical_json()?)?;

        let mut r = good.clone();
        r.context_id.clear();
        assert_eq!(r.to_canonical_json(), Err(NodeListError::EmptyContextId));
        let empty = text.replacen(r#""context_id":"node-list""#, r#""context_id":"""#, 1);
        assert_ne!(empty, text);
        assert_eq!(
            NodeListRecord::from_canonical_json(empty.as_bytes()),
            Err(NodeListError::EmptyContextId)
        );

        let mut r = good;
        r.sequence = 0;
        assert_eq!(r.to_canonical_json(), Err(NodeListError::ZeroSequence));
        Ok(())
    }

    /// A JSON error carries the failure's category and position and never the
    /// text it read.
    #[test]
    fn a_json_error_does_not_echo_the_input() -> TestResult {
        let text = String::from_utf8(signed_record(&key(9))?.to_canonical_json()?)?;
        let marker = "attacker-chosen-text";
        let hostile = text.replacen('{', &format!(r#"{{"{marker}":1,"#), 1);
        let Err(error) = NodeListRecord::from_canonical_json(hostile.as_bytes()) else {
            return Err("an unknown member was accepted".into());
        };
        assert!(matches!(
            error,
            NodeListError::Json {
                category: serde_json::error::Category::Data,
                line: 1,
                ..
            }
        ));
        assert!(!error.to_string().contains(marker), "{error}");
        Ok(())
    }

    /// `signed_record` with `context_id` padded so its canonical JSON is
    /// exactly `len` bytes. The signature is not recomputed; encoding does not
    /// check it.
    fn record_of_json_len(len: usize) -> TestResult<NodeListRecord> {
        let mut record = signed_record(&key(9))?;
        let base = record.to_canonical_json()?.len();
        record.context_id.push_str(&"a".repeat(len - base));
        Ok(record)
    }

    /// A record whose canonical JSON is exactly `Max blob size − 33` bytes
    /// encodes, decodes back, and fits a frame.
    #[test]
    fn a_record_of_exactly_the_maximum_encodes() -> TestResult {
        let record = record_of_json_len(MAX_NODE_LIST_VALUE_LEN)?;
        let json = record.to_canonical_json()?;
        assert_eq!(json.len(), MAX_NODE_LIST_VALUE_LEN);
        assert_eq!(NodeListRecord::from_canonical_json(&json)?, record);
        let frame = encode_node_list_frame(&record)?;
        assert_eq!(
            frame.len(),
            NODE_LIST_FRAME_PREFIX_LEN + MAX_NODE_LIST_VALUE_LEN
        );
        Ok(())
    }

    /// One byte past the maximum is refused on encode.
    #[test]
    fn a_record_one_byte_over_the_maximum_does_not_encode() -> TestResult {
        let record = record_of_json_len(MAX_NODE_LIST_VALUE_LEN + 1)?;
        assert_eq!(
            record.to_canonical_json(),
            Err(NodeListError::TooLarge(MAX_NODE_LIST_VALUE_LEN + 1))
        );
        Ok(())
    }

    #[test]
    fn a_record_too_large_for_a_frame_does_not_encode() -> TestResult {
        let mut record = signed_record(&key(9))?;
        let one = record.entries[0].clone();
        record.entries = vec![one; 400];
        assert!(matches!(
            record.to_canonical_json(),
            Err(NodeListError::TooLarge(len)) if len > MAX_NODE_LIST_VALUE_LEN
        ));
        assert!(matches!(
            encode_node_list_frame(&record),
            Err(NodeListFrameError::Record(NodeListError::TooLarge(_)))
        ));
        Ok(())
    }

    // §9.10.12's rules for the 0x06 frame and its PUBLISH, one test each.

    fn frame() -> TestResult<(NodeListRecord, Vec<u8>)> {
        let record = signed_record(&key(9))?;
        let bytes = encode_node_list_frame(&record)?;
        Ok((record, bytes))
    }

    #[test]
    fn frame_round_trips() -> TestResult {
        let (record, bytes) = frame()?;
        assert_eq!(bytes[0], 6);
        assert_eq!(&bytes[1..33], record.governor.as_bytes());
        assert_eq!(decode_node_list_frame(&bytes)?, record);
        Ok(())
    }

    #[test]
    fn frame_rule_version_is_read_first() -> TestResult {
        let (_, mut bytes) = frame()?;
        bytes[0] = 0x02;
        assert_eq!(
            decode_node_list_frame(&bytes),
            Err(NodeListFrameError::WrongVersion(2))
        );
        // A one-byte frame of the wrong version fails on its version.
        assert_eq!(
            decode_node_list_frame(&[0x05]),
            Err(NodeListFrameError::WrongVersion(5))
        );
        Ok(())
    }

    #[test]
    fn frame_rule_shorter_than_the_prefix() -> TestResult {
        let (_, bytes) = frame()?;
        assert_eq!(
            decode_node_list_frame(&bytes[..32]),
            Err(NodeListFrameError::TooShort(32))
        );
        assert_eq!(
            decode_node_list_frame(&[]),
            Err(NodeListFrameError::TooShort(0))
        );
        Ok(())
    }

    #[test]
    fn frame_rule_value_longer_than_max_blob_size_minus_33() {
        let mut bytes = vec![6u8; MAX_BLOB_SIZE + 1];
        bytes[1..33].fill(0x33);
        assert_eq!(
            decode_node_list_frame(&bytes),
            Err(NodeListFrameError::ValueTooLarge(MAX_BLOB_SIZE + 1 - 33))
        );
    }

    /// A `value` of exactly `Max blob size − 33` bytes passes the length rule
    /// and is then read as record JSON.
    #[test]
    fn frame_rule_value_of_exactly_the_maximum_reaches_the_json_rule() {
        let mut bytes = vec![b' '; NODE_LIST_FRAME_PREFIX_LEN + MAX_NODE_LIST_VALUE_LEN];
        bytes[0] = NODE_LIST_FRAME_VERSION;
        bytes[1..33].fill(0x33);
        assert!(matches!(
            decode_node_list_frame(&bytes),
            Err(NodeListFrameError::Record(NodeListError::Json { .. }))
        ));
    }

    #[test]
    fn frame_rule_value_is_not_canonical_record_json() -> TestResult {
        let (_, bytes) = frame()?;
        let mut spaced = bytes[..33].to_vec();
        spaced.extend_from_slice(b" ");
        spaced.extend_from_slice(&bytes[33..]);
        assert_eq!(
            decode_node_list_frame(&spaced),
            Err(NodeListFrameError::Record(NodeListError::NotCanonical))
        );
        assert!(matches!(
            decode_node_list_frame(&bytes[..33]),
            Err(NodeListFrameError::Record(NodeListError::Json { .. }))
        ));
        Ok(())
    }

    #[test]
    fn frame_rule_governor_differs_from_the_json() -> TestResult {
        let (_, mut bytes) = frame()?;
        bytes[1] ^= 1;
        assert_eq!(
            decode_node_list_frame(&bytes),
            Err(NodeListFrameError::GovernorMismatch)
        );
        Ok(())
    }

    #[test]
    fn publish_rule_routing_id_derives_from_the_context_id() -> TestResult {
        let (record, bytes) = frame()?;
        assert_eq!(
            check_node_list_publish(&node_list_routing_id(&record.context_id), &bytes)?,
            record
        );
        assert_eq!(
            check_node_list_publish(&node_list_routing_id("other"), &bytes),
            Err(NodeListFrameError::RoutingIdMismatch)
        );
        Ok(())
    }

    /// The classifier's nls row: a node-list frame is of its kind only at
    /// the routing id its own `context_id` derives, and of no kind at another
    /// context's id or at an identifier-derived id of its governor.
    #[test]
    fn a_node_list_frame_classifies_only_at_its_context_routing_id() -> TestResult {
        use super::super::kind::{NodeRecordKind, classify_node_record};
        let (record, bytes) = frame()?;
        assert_eq!(
            classify_node_record(&node_list_routing_id(&record.context_id), &bytes),
            Some(NodeRecordKind::NodeList)
        );
        for elsewhere in [
            node_list_routing_id("other"),
            scp_kel::routing_id(scp_kel::RoutingKind::KeyEvents, &record.governor),
            scp_kel::routing_id(scp_kel::RoutingKind::ServiceRecord, &record.governor),
        ] {
            assert_eq!(classify_node_record(&elsewhere, &bytes), None);
        }
        Ok(())
    }

    /// A store admits the record and each entry under the chains it retains,
    /// with the same key a party's verification reads at
    /// `signing_key_state_head`; another identity's chain, a head off the
    /// chain, a wrong signer and a moved URL are refused.
    #[test]
    fn a_store_admits_under_the_chain_it_retains() -> TestResult {
        let gov = governor()?;
        let record = record_of(&gov, &key(9))?;
        let admitted = AdmittedNodeListRecord::admit(record.clone(), &gov.retained()?)?;
        let verified = VerifiedNodeListRecord::verify(
            record.clone(),
            NodeListKeyClass::Attribution,
            &gov.resolved()?,
        )?;
        assert_eq!(admitted.signing_key(), verified.signing_key());
        assert_eq!(admitted.record(), &record);
        assert_eq!(
            AdmittedNodeListRecord::admit(record.clone(), &operator()?.retained()?),
            Err(NodeListError::GovernorKey(
                AnchoredKeyError::IdentityMismatch
            ))
        );
        let mut off_chain = record.clone();
        off_chain.signing_key_state_head = [0x22; 32];
        assert_eq!(
            AdmittedNodeListRecord::admit(off_chain, &gov.retained()?),
            Err(NodeListError::GovernorKey(AnchoredKeyError::HeadNotOnChain))
        );
        assert!(matches!(
            AdmittedNodeListRecord::admit(record_of(&gov, &key(8))?, &gov.retained()?),
            Err(NodeListError::Signature(_))
        ));

        let op = operator()?;
        for entry in &record.entries {
            let admitted = AdmittedNodeListEntry::admit(entry, &op.retained()?)?;
            let verified = VerifiedNodeListEntry::verify(entry.clone(), &op.resolved()?)?;
            assert_eq!(admitted.node_key(), verified.binding().node_key());
            assert_eq!(admitted.node_id(), verified.binding().node_id());
            assert_eq!(admitted.operator(), &entry.binding.operator);
            assert!(matches!(
                AdmittedNodeListEntry::admit(entry, &gov.retained()?),
                Err(NodeListEntryError::Binding(NodeBindingError::OperatorKey(
                    AnchoredKeyError::IdentityMismatch
                )))
            ));
        }
        let mut moved = entry(2, "wss://a.example.com/scp/v1", true)?;
        moved.url = NodeUrl::new("wss://c.example.com/scp/v1")?;
        assert_eq!(
            AdmittedNodeListEntry::admit(&moved, &op.retained()?),
            Err(NodeListEntryError::UrlHashMismatch)
        );
        Ok(())
    }

    /// The governor's chain later drops the record's signing key
    /// `Compromised`, and rotates again after that: a party's attribution and a store's admission hold no
    /// first-seen record, so each refuses (§9.7.1); Standing reads the
    /// head's key and is unaffected.
    #[test]
    fn a_later_compromised_governor_key_is_refused() -> TestResult {
        let gov = governor()?;
        let record = record_of(&gov, &key(9))?;
        let compromised = gov
            .rotate_dropping(10, scp_did::KeyCondition::Compromised)?
            .rotate(11)?;
        let refused = Err(NodeListError::GovernorKeyCompromised { from: 1 });
        assert_eq!(
            VerifiedNodeListRecord::verify(
                record.clone(),
                NodeListKeyClass::Attribution,
                &compromised.resolved()?
            )
            .map(|_| ()),
            refused
        );
        assert_eq!(
            AdmittedNodeListRecord::admit(record, &compromised.retained()?).map(|_| ()),
            refused
        );
        Ok(())
    }

    /// The operator's chain later drops a binding's signing key
    /// `Compromised`, and rotates again after that: a store admits no entry
    /// under it.
    #[test]
    fn an_entry_under_a_later_compromised_operator_key_is_not_admitted() -> TestResult {
        let listed = entry(2, "wss://a.example.com/scp/v1", true)?;
        let compromised = operator()?
            .rotate_dropping(4, scp_did::KeyCondition::Compromised)?
            .rotate(5)?;
        assert_eq!(
            AdmittedNodeListEntry::admit(&listed, &compromised.retained()?).map(|_| ()),
            Err(NodeListEntryError::Binding(
                NodeBindingError::OperatorKeyCompromised { from: 1 }
            ))
        );
        Ok(())
    }
}
