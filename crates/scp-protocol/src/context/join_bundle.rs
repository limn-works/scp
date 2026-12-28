//! The `InvitationBundle` of `05-contexts.md` §5.12.3.1: the join bundle of
//! §5.16.6 a running context delivers to a joiner after it finalizes the
//! joiner's Add, with the context's metadata.
//!
//! The bundle is a `MessagePack` map of its fourteen fields in §5.12.3.1's
//! order (§17.5). Each byte field is a bin holding the record its own codec
//! reads, and an `Identifier` is its text form (`03-identity.md` §3.1):
//!
//! ```text
//! add_entry              = chain_entry ‖ BE32(len(item)) ‖ item
//! founding_confirmations = BE32(c) ‖ c × founding_confirmation (4,828)
//! contested_branches     = per Contested position, ascending:
//!                          BE32(len(id)) ‖ id ‖ BE32(b) ‖ b × (BE32(f) ‖ f × (BE32(len) ‖ frame))
//! checkpoint_leaves[i]   = BE32(len(leaf)) ‖ leaf ‖ proof
//! proof                  = BE64(leaf_index) ‖ BE64(tree_size) ‖ BE8(m) ‖ m × hash (32)
//! ```
//!
//! Its reader runs the codec of every field but `checkpoint`, each leaf of
//! `checkpoint_leaves` through the `09-security-model.md` §9.5.2 leaf codec,
//! and the bundle's own wire checks (§5.12.3.1 "Wire checks"): `context_id`
//! and `creator_did` name the carried genesis record's context and creator,
//! the founding confirmations and `checkpoint_read_bans` ascend with no
//! repeat, `contested_branches` passes its codec's checks, a field the spec's field comments say is empty is empty, and the
//! Add's item length passes `MAX_ITEM_BYTES` before any byte of the item is
//! read. `checkpoint` passes unparsed until the `ContextStateSnapshot` codec
//! reaches this crate (SCP-337). The checks of §5.16.6, "Checks before
//! joining", read state, and the joiner runs them on what this type holds
//! (RCTX-035).

use scp_did::Identifier;
use scp_event_log::leaf::{LeafError, ReceivedLeaf};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::address_record::{AddressRecordError, ReceivedAddressRecord};
use super::baseline::{BaselineError, ReceivedBaselineFrame};
use super::chain::{ChainError, ReceivedChainEntry};
use super::genesis::{GenesisRecord, GenesisRecordError, MAX_OPERATORS, context_id};
use super::head_route::{FOUNDING_CONFIRMATION_LEN, FoundingConfirmation};
use super::inclusion_path::{InclusionPath, InclusionPathError};
use super::join_key::JOIN_KEY_GRANT_LEN;
use super::key_positions::{ContestedBranches, ContestedBranchesError};
use super::metadata::{IdentifierText, MetadataSnapshot};
use super::params::{ContextMode, ContextParamsWireError, GenesisParams};
use super::record_carrier::{MAX_BUNDLE_CHUNKS, MAX_RECORD_CHUNK_BYTES};
use super::submission::check_item_len;
use crate::bytes::{Reader, put_var};

/// The longest bundle a reader reads or a writer writes.
///
/// It is the invitation bundle's bound in `05-contexts.md` §5.16.7,
/// "Records larger than one blob": `MAX_BUNDLE_CHUNKS` chunks of
/// `MAX_RECORD_CHUNK_BYTES`, past which a context can admit no member.
pub const MAX_INVITATION_BUNDLE_BYTES: usize = MAX_BUNDLE_CHUNKS as usize * MAX_RECORD_CHUNK_BYTES;

/// Why a join bundle or one of its parts was refused. No variant carries
/// bytes from the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JoinBundleError {
    /// The bundle is longer than [`MAX_INVITATION_BUNDLE_BYTES`].
    #[error("invitation bundle of {0} bytes exceeds MAX_INVITATION_BUNDLE_BYTES")]
    TooLong(usize),
    /// The bytes are not the bundle's `MessagePack` map, or a value in it
    /// is not of its field's type.
    #[error("the bytes are not an invitation bundle's MessagePack form")]
    Wire,
    /// The bytes decode to a bundle whose encoding is other bytes: a field
    /// out of order, an integer in a longer form, or a struct as an array.
    #[error("the bytes are not the invitation bundle's one encoding")]
    NonCanonical,
    /// `context_params` fails a check of §5.12.3.5 "Acceptance".
    #[error("context_params: {0}")]
    ContextParams(ContextParamsWireError),
    /// `context_id` is not the identifier of the genesis record's
    /// `genesis_hash`.
    #[error("context_id is not the genesis record's context")]
    ContextId,
    /// `creator_did` is not the genesis record's `creator`.
    #[error("creator_did is not the genesis record's creator")]
    CreatorDid,
    /// `genesis_record` fails its codec.
    #[error("genesis_record: {0}")]
    GenesisRecord(GenesisRecordError),
    /// `address_record` fails its codec.
    #[error("address_record: {0}")]
    AddressRecord(AddressRecordError),
    /// The chain entry of `add_entry` fails its codec.
    #[error("add_entry chain entry: {0}")]
    AddEntry(ChainError),
    /// `add_entry`'s `BE32(len(item))` counts more than `MAX_ITEM_BYTES`.
    #[error("add_entry item of {0} bytes exceeds MAX_ITEM_BYTES")]
    AddItemTooLong(usize),
    /// `add_entry` ends inside `BE32(len(item))` or its item.
    #[error("add_entry ends before its item does")]
    AddEntryTruncated,
    /// Bytes follow `add_entry`'s item.
    #[error("{0} bytes follow add_entry's item")]
    AddEntryTrailingBytes(usize),
    /// `baseline` fails its codec.
    #[error("baseline: {0}")]
    Baseline(BaselineError),
    /// `join_key_seal` is not `JOIN_KEY_GRANT_LEN` bytes.
    #[error("join_key_seal is {0} bytes, not 1,713")]
    JoinKeySealLength(usize),
    /// More than `MAX_OPERATORS` founding confirmations.
    #[error("{0} founding confirmations exceed MAX_OPERATORS")]
    FoundingCount(u32),
    /// A founding confirmation's operator sorts below the one before it.
    #[error("founding confirmations are not in ascending order of operators")]
    FoundingOrder,
    /// Two founding confirmations name one operator.
    #[error("two founding confirmations name one operator")]
    FoundingDuplicate,
    /// `founding_confirmations` ends inside `BE32(c)` or a confirmation.
    #[error("founding_confirmations ends before its last confirmation does")]
    FoundingTruncated,
    /// Bytes follow the last founding confirmation.
    #[error("{0} bytes follow the founding confirmations")]
    FoundingTrailingBytes(usize),
    /// A founding confirmation's signature field breaks a rule of
    /// `09-security-model.md` §9.5 "The signature field".
    #[error("founding confirmation: {0}")]
    FoundingConfirmation(super::head_route::HeadRouteError),
    /// A checkpoint leaf ends inside `BE32(len(leaf))`, the leaf or its
    /// proof.
    #[error("a checkpoint leaf ends before its proof does")]
    LeafTruncated,
    /// Bytes follow a checkpoint leaf's proof.
    #[error("{0} bytes follow a checkpoint leaf's proof")]
    LeafTrailingBytes(usize),
    /// A checkpoint leaf is longer than `BE32` counts, or its proof holds
    /// more than 255 hashes.
    #[error("a checkpoint leaf or its proof is longer than its length prefix holds")]
    LeafTooLong,
    /// A checkpoint leaf fails the `09-security-model.md` §9.5.2 leaf codec.
    #[error("checkpoint leaf: {0}")]
    Leaf(LeafError),
    /// `founding_confirmations` holds confirmations while the baseline's
    /// `p_add` is 2 or less, where §5.12.3.1 has it `BE32(0)`.
    #[error("{count} founding confirmations at p_add {p_add}, which carries none")]
    FoundingNotExpected {
        /// The number of confirmations.
        count: usize,
        /// The baseline's `p_add`.
        p_add: u64,
    },
    /// `checkpoint_read_bans` holds identifiers while `context_params`'
    /// `mode` is not `Broadcast` or `checkpoint` is empty, where §5.12.3.1
    /// has it empty.
    #[error("{count} checkpoint_read_bans outside a broadcast authors group's checkpoint")]
    ReadBansNotExpected {
        /// The number of identifiers.
        count: usize,
    },
    /// An identifier of `checkpoint_read_bans` does not sort after the one
    /// before it.
    #[error("checkpoint_read_bans is not in ascending order with no repeat")]
    ReadBansOrder,
    /// `contested_branches` fails its codec or a wire check of §5.12.3.1,
    /// "Contested branches".
    #[error("contested_branches: {0}")]
    ContestedBranches(ContestedBranchesError),
}

// ---------------------------------------------------------------------------
// The Add entry
// ---------------------------------------------------------------------------

/// The Add's chain entry and item at `p_add` (`05-contexts.md` §5.12.3.1
/// `add_entry`): `chain_entry ‖ BE32(len(item)) ‖ item`. The item's `side`
/// carries the joiner's Welcome (§5.16.5 "Submission").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddEntry {
    entry: ReceivedChainEntry,
    item: Vec<u8>,
}

impl AddEntry {
    /// Reads `chain_entry ‖ BE32(len(item)) ‖ item`, the whole of `bytes`.
    /// The item length passes `MAX_ITEM_BYTES` (`09-security-model.md`
    /// §9.18.11) before any byte of the item is read.
    ///
    /// # Errors
    ///
    /// [`JoinBundleError::AddEntry`] when the chain entry fails its codec;
    /// [`JoinBundleError::AddItemTooLong`];
    /// [`JoinBundleError::AddEntryTruncated`]; and
    /// [`JoinBundleError::AddEntryTrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, JoinBundleError> {
        let mut reader = Reader::new(bytes);
        let entry = ReceivedChainEntry::read(&mut reader).map_err(JoinBundleError::AddEntry)?;
        let len = reader.be32().ok_or(JoinBundleError::AddEntryTruncated)?;
        // A length that does not fit a `usize` is past the bound too.
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        check_item_len(len).map_err(|error| JoinBundleError::AddItemTooLong(error.0))?;
        let item = reader
            .take(len)
            .ok_or(JoinBundleError::AddEntryTruncated)?
            .to_vec();
        if reader.remaining() != 0 {
            return Err(JoinBundleError::AddEntryTrailingBytes(reader.remaining()));
        }
        Ok(Self { entry, item })
    }

    /// The Add's chain entry.
    #[must_use]
    pub const fn entry(&self) -> &ReceivedChainEntry {
        &self.entry
    }

    /// The Add's item, at most `MAX_ITEM_BYTES` bytes.
    #[must_use]
    pub fn item(&self) -> &[u8] {
        &self.item
    }

    /// `chain_entry ‖ BE32(len(item)) ‖ item`: the bytes it was read from.
    ///
    /// # Errors
    ///
    /// [`JoinBundleError::AddItemTooLong`] for an item longer than `BE32`
    /// counts, which `decode`'s `MAX_ITEM_BYTES` bound excludes.
    pub fn encode(&self) -> Result<Vec<u8>, JoinBundleError> {
        let mut out = self.entry.encode();
        out.reserve(self.item.len().saturating_add(4));
        put_var(&mut out, &self.item).ok_or(JoinBundleError::AddItemTooLong(self.item.len()))?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Founding confirmations
// ---------------------------------------------------------------------------

/// The founding confirmations a join bundle carries (`05-contexts.md`
/// §5.16.6 "Join bundle").
///
/// The wire form is `BE32(c) ‖ c × founding_confirmation`, in strictly
/// ascending byte order of operators, at most `MAX_OPERATORS`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FoundingConfirmations(Vec<FoundingConfirmation>);

impl FoundingConfirmations {
    /// Holds `confirmations` in ascending byte order of operators.
    ///
    /// # Errors
    ///
    /// [`JoinBundleError::FoundingCount`] for more than `MAX_OPERATORS`
    /// confirmations, and [`JoinBundleError::FoundingDuplicate`] when two
    /// name one operator.
    pub fn new(mut confirmations: Vec<FoundingConfirmation>) -> Result<Self, JoinBundleError> {
        if confirmations.len() > MAX_OPERATORS {
            return Err(JoinBundleError::FoundingCount(
                u32::try_from(confirmations.len()).unwrap_or(u32::MAX),
            ));
        }
        confirmations.sort_unstable_by(|a, b| a.operator.as_bytes().cmp(b.operator.as_bytes()));
        if confirmations
            .windows(2)
            .any(|pair| pair[0].operator == pair[1].operator)
        {
            return Err(JoinBundleError::FoundingDuplicate);
        }
        Ok(Self(confirmations))
    }

    /// Reads `BE32(c) ‖ c × founding_confirmation`, the whole of `bytes`.
    /// `c` passes `MAX_OPERATORS` before any confirmation byte is read.
    ///
    /// # Errors
    ///
    /// [`JoinBundleError::FoundingTruncated`];
    /// [`JoinBundleError::FoundingCount`];
    /// [`JoinBundleError::FoundingDuplicate`] and
    /// [`JoinBundleError::FoundingOrder`] for confirmations not in strictly
    /// ascending order of operators; and
    /// [`JoinBundleError::FoundingTrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, JoinBundleError> {
        let mut reader = Reader::new(bytes);
        let count = reader.be32().ok_or(JoinBundleError::FoundingTruncated)?;
        if !usize::try_from(count).is_ok_and(|count| count <= MAX_OPERATORS) {
            return Err(JoinBundleError::FoundingCount(count));
        }
        let mut confirmations: Vec<FoundingConfirmation> = Vec::new();
        for _ in 0..count {
            let raw = reader
                .take(FOUNDING_CONFIRMATION_LEN)
                .ok_or(JoinBundleError::FoundingTruncated)?;
            // `take` returned exactly the confirmation's length, so the
            // codec refuses only a malformed signature field.
            let confirmation =
                FoundingConfirmation::decode(raw).map_err(JoinBundleError::FoundingConfirmation)?;
            if let Some(last) = confirmations.last() {
                match last
                    .operator
                    .as_bytes()
                    .cmp(confirmation.operator.as_bytes())
                {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => return Err(JoinBundleError::FoundingDuplicate),
                    std::cmp::Ordering::Greater => return Err(JoinBundleError::FoundingOrder),
                }
            }
            confirmations.push(confirmation);
        }
        if reader.remaining() != 0 {
            return Err(JoinBundleError::FoundingTrailingBytes(reader.remaining()));
        }
        Ok(Self(confirmations))
    }

    /// The confirmations, in ascending byte order of operators.
    #[must_use]
    pub fn as_slice(&self) -> &[FoundingConfirmation] {
        &self.0
    }

    /// `BE32(c) ‖ c × founding_confirmation`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + FOUNDING_CONFIRMATION_LEN * self.0.len());
        // At most `MAX_OPERATORS` confirmations, so `c` fits `BE32`.
        out.extend_from_slice(
            &u32::try_from(self.0.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for confirmation in &self.0 {
            out.extend_from_slice(&confirmation.encode());
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Checkpoint leaves
// ---------------------------------------------------------------------------

/// One `checkpoint_leaves` element (`05-contexts.md` §5.12.3.1).
///
/// It is a leaf, read by the `09-security-model.md` §9.5.2 leaf codec, and
/// its RFC 6962 inclusion proof against the Merkle root of the Welcome's
/// `scp_event_log_head` body, `BE32(len(leaf)) ‖ leaf ‖ proof`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointLeaf {
    /// The leaf.
    pub leaf: ReceivedLeaf,
    /// The leaf's inclusion proof.
    pub proof: InclusionPath,
}

impl CheckpointLeaf {
    /// Reads `BE32(len(leaf)) ‖ leaf ‖ proof`, the whole of `bytes`.
    ///
    /// # Errors
    ///
    /// [`JoinBundleError::LeafTruncated`],
    /// [`JoinBundleError::Leaf`] for leaf bytes the leaf codec refuses, and
    /// [`JoinBundleError::LeafTrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, JoinBundleError> {
        let mut reader = Reader::new(bytes);
        let leaf_bytes = reader.var().ok_or(JoinBundleError::LeafTruncated)?;
        let leaf = ReceivedLeaf::decode(leaf_bytes).map_err(JoinBundleError::Leaf)?;
        let proof = InclusionPath::read(&mut reader).map_err(|error| match error {
            InclusionPathError::Truncated
            | InclusionPathError::PathTruncated
            | InclusionPathError::PathTooLong => JoinBundleError::LeafTruncated,
        })?;
        if reader.remaining() != 0 {
            return Err(JoinBundleError::LeafTrailingBytes(reader.remaining()));
        }
        Ok(Self { leaf, proof })
    }

    /// The one check of what [`Self::encode`] can write: a leaf `BE32`
    /// counts and a proof of at most 255 hashes.
    ///
    /// # Errors
    ///
    /// [`JoinBundleError::LeafTooLong`].
    fn check(&self) -> Result<(), JoinBundleError> {
        if u32::try_from(self.leaf.encode().len()).is_err()
            || u8::try_from(self.proof.path.len()).is_err()
        {
            return Err(JoinBundleError::LeafTooLong);
        }
        Ok(())
    }

    /// `BE32(len(leaf)) ‖ leaf ‖ proof`.
    ///
    /// # Errors
    ///
    /// [`JoinBundleError::LeafTooLong`] when the leaf is longer than `BE32`
    /// counts or the proof holds more than 255 hashes.
    pub fn encode(&self) -> Result<Vec<u8>, JoinBundleError> {
        self.check()?;
        let leaf = self.leaf.encode();
        let mut out = Vec::with_capacity(
            leaf.len()
                .saturating_add(4)
                .saturating_add(self.proof.encoded_len()),
        );
        put_var(&mut out, leaf).ok_or(JoinBundleError::LeafTooLong)?;
        self.proof
            .write(&mut out)
            .map_err(|_| JoinBundleError::LeafTooLong)?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// InvitationBundle
// ---------------------------------------------------------------------------

/// The fields of an [`InvitationBundle`], each in its wire form
/// (`05-contexts.md` §5.12.3.1), for [`InvitationBundle::new`].
#[derive(Debug, Clone)]
pub struct InvitationBundleConfig {
    /// The identifier of the context, `context_id(genesis_hash)`.
    pub context_id: String,
    /// The genesis creator the context's `0xFF02` extension commits.
    pub creator_did: Identifier,
    /// The context's genesis record (§5.16.6).
    pub genesis_record: Vec<u8>,
    /// `c`, kept as received (§5.12.3.5).
    pub context_params: GenesisParams,
    /// The latest address record with its assignments (§5.16.5).
    pub address_record: Vec<u8>,
    /// `chain_entry ‖ BE32(len(item)) ‖ item` of the Add at `p_add`.
    pub add_entry: Vec<u8>,
    /// `baseline_body ‖ BE32(k) ‖ k × record_sig` (§5.16.6).
    pub baseline: Vec<u8>,
    /// `enc (1,665) ‖ ct (48)`, 1,713 bytes: the join-time key sealed to the
    /// joiner.
    pub join_key_seal: Vec<u8>,
    /// The founding confirmations the context holds when `p_add` exceeds
    /// 2, none otherwise.
    pub founding_confirmations: FoundingConfirmations,
    /// The `ContextStateSnapshot` of the latest `Checkpoint` leaf at or
    /// before `p_add`, or empty.
    // Stub — see SCP-337: the bytes pass unparsed until the
    // `ContextStateSnapshot` codec of SCP-337 reaches this crate.
    pub checkpoint: Vec<u8>,
    /// That `Checkpoint` leaf and every later leaf through `p_add`, or
    /// every leaf from 0, each with its inclusion proof.
    pub checkpoint_leaves: Vec<CheckpointLeaf>,
    /// An authors group's full `read_bans` set, ascending; empty otherwise.
    pub checkpoint_read_bans: Vec<Identifier>,
    /// The branch frames of every Contested position the baseline records,
    /// each from its fork point to one head; empty when none is Contested.
    pub contested_branches: ContestedBranches,
    /// The structural and operational metadata.
    pub metadata_snapshot: MetadataSnapshot,
}

/// The `InvitationBundle` of `05-contexts.md` §5.12.3.1, each field but
/// `checkpoint` parsed by its own codec.
///
/// [`Self::new`] and [`Self::from_wire_bytes`] run one check of every field,
/// so no value breaks a rule the reader enforces. The bundle carries no
/// signature: each field a joiner installs authority from is authenticated
/// by the record that carries it (§5.12.3.1 "Authentication"), and the
/// joiner runs the checks of §5.16.6 on these fields before it installs
/// anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitationBundle {
    context_id: String,
    creator_did: Identifier,
    genesis_record: GenesisRecord,
    address_record: ReceivedAddressRecord,
    add_entry: AddEntry,
    baseline: ReceivedBaselineFrame,
    join_key_seal: [u8; JOIN_KEY_GRANT_LEN],
    founding_confirmations: FoundingConfirmations,
    checkpoint: Vec<u8>,
    checkpoint_leaves: Vec<CheckpointLeaf>,
    checkpoint_read_bans: Vec<Identifier>,
    contested_branches: ContestedBranches,
    metadata_snapshot: MetadataSnapshot,
}

impl InvitationBundle {
    /// Builds a bundle from its fields, running every check the reader
    /// runs.
    ///
    /// # Errors
    ///
    /// The [`JoinBundleError`] of the first field that fails its codec or a
    /// wire check, in field order.
    pub fn new(config: InvitationBundleConfig) -> Result<Self, JoinBundleError> {
        check_fields(config)
    }

    /// The bundle's `MessagePack` bytes, the map of its fourteen fields in
    /// §5.12.3.1's order.
    ///
    /// The bytes are written into one [`Zeroizing`] buffer sized by a
    /// counting pass first, so no outgrown buffer holding part of the
    /// bundle is freed unwiped.
    ///
    /// # Errors
    ///
    /// [`JoinBundleError::LeafTooLong`] for a checkpoint leaf the wire
    /// cannot carry; [`JoinBundleError::TooLong`] past
    /// [`MAX_INVITATION_BUNDLE_BYTES`]; and [`JoinBundleError::Wire`] when
    /// the encoder fails or outgrows the buffer the counting pass sized.
    pub fn to_wire_bytes(&self) -> Result<Zeroizing<Vec<u8>>, JoinBundleError> {
        let wire = self.wire()?;
        let mut counter = ByteCounter(0);
        rmp_serde::encode::write_named(&mut counter, &wire).map_err(|_| JoinBundleError::Wire)?;
        let capacity = counter.0;
        check_len(capacity)?;
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        rmp_serde::encode::write_named(&mut *out, &wire).map_err(|_| JoinBundleError::Wire)?;
        if out.capacity() != capacity {
            // The buffer reallocated, so a fragment may sit in freed memory.
            return Err(JoinBundleError::Wire);
        }
        Ok(out)
    }

    /// Reads a bundle from its `MessagePack` bytes, after a length check
    /// that runs before any parse, and refuses any bytes but the bundle's
    /// one encoding.
    ///
    /// # Errors
    ///
    /// [`JoinBundleError::TooLong`] past [`MAX_INVITATION_BUNDLE_BYTES`];
    /// [`JoinBundleError::Wire`] for bytes that are not the bundle's map;
    /// the error of the first field that fails its codec or a wire check;
    /// and [`JoinBundleError::NonCanonical`] for any other encoding of a
    /// valid bundle.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, JoinBundleError> {
        check_len(bytes.len())?;
        let wire: InvitationBundleWire =
            rmp_serde::from_slice(bytes).map_err(|_| JoinBundleError::Wire)?;
        let bundle = check_fields(InvitationBundleConfig {
            context_id: wire.context_id,
            creator_did: wire.creator_did.0,
            genesis_record: wire.genesis_record,
            context_params: GenesisParams::from_wire(wire.context_params)
                .map_err(JoinBundleError::ContextParams)?,
            address_record: wire.address_record,
            add_entry: wire.add_entry,
            baseline: wire.baseline,
            join_key_seal: wire.join_key_seal,
            founding_confirmations: FoundingConfirmations::decode(&wire.founding_confirmations)?,
            checkpoint: wire.checkpoint,
            checkpoint_leaves: wire
                .checkpoint_leaves
                .iter()
                .map(|leaf| CheckpointLeaf::decode(leaf))
                .collect::<Result<_, _>>()?,
            checkpoint_read_bans: wire
                .checkpoint_read_bans
                .into_iter()
                .map(|text| text.0)
                .collect(),
            contested_branches: ContestedBranches::decode(&wire.contested_branches)
                .map_err(JoinBundleError::ContestedBranches)?,
            metadata_snapshot: wire.metadata_snapshot,
        })?;
        if *bundle.to_wire_bytes()? != *bytes {
            return Err(JoinBundleError::NonCanonical);
        }
        Ok(bundle)
    }

    /// The context's identifier.
    #[must_use]
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// The genesis creator, the genesis record's `creator`.
    #[must_use]
    pub const fn creator_did(&self) -> Identifier {
        self.creator_did
    }

    /// The genesis record, decoded with `context_params`.
    #[must_use]
    pub const fn genesis_record(&self) -> &GenesisRecord {
        &self.genesis_record
    }

    /// `c`, kept as received: the genesis record's parameters.
    #[must_use]
    pub const fn context_params(&self) -> &GenesisParams {
        self.genesis_record.params()
    }

    /// The latest address record.
    #[must_use]
    pub const fn address_record(&self) -> &ReceivedAddressRecord {
        &self.address_record
    }

    /// The Add's chain entry and item at `p_add`.
    #[must_use]
    pub const fn add_entry(&self) -> &AddEntry {
        &self.add_entry
    }

    /// The signed baseline at `p_add`, read under the genesis record's
    /// `genesis_hash`.
    #[must_use]
    pub const fn baseline(&self) -> &ReceivedBaselineFrame {
        &self.baseline
    }

    /// The join-time key sealed to the joiner, `enc (1,665) ‖ ct (48)`.
    #[must_use]
    pub const fn join_key_seal(&self) -> &[u8; JOIN_KEY_GRANT_LEN] {
        &self.join_key_seal
    }

    /// The founding confirmations, in ascending byte order of operators.
    #[must_use]
    pub const fn founding_confirmations(&self) -> &FoundingConfirmations {
        &self.founding_confirmations
    }

    /// The checkpoint snapshot's bytes, empty when none lies at or before
    /// `p_add`.
    #[must_use]
    pub fn checkpoint(&self) -> &[u8] {
        &self.checkpoint
    }

    /// The checkpoint leaves, each with its inclusion proof.
    #[must_use]
    pub fn checkpoint_leaves(&self) -> &[CheckpointLeaf] {
        &self.checkpoint_leaves
    }

    /// An authors group's `read_bans`, in ascending byte order.
    #[must_use]
    pub fn checkpoint_read_bans(&self) -> &[Identifier] {
        &self.checkpoint_read_bans
    }

    /// The branch frames of the Contested positions, which a Welcome joiner
    /// installs those positions from (`09-security-model.md` §9.7.1).
    #[must_use]
    pub const fn contested_branches(&self) -> &ContestedBranches {
        &self.contested_branches
    }

    /// The structural and operational metadata.
    #[must_use]
    pub const fn metadata_snapshot(&self) -> &MetadataSnapshot {
        &self.metadata_snapshot
    }

    /// The bundle's wire form, every record re-encoded to the bytes it was
    /// read from.
    fn wire(&self) -> Result<InvitationBundleWire, JoinBundleError> {
        Ok(InvitationBundleWire {
            context_id: self.context_id.clone(),
            creator_did: IdentifierText(self.creator_did),
            genesis_record: self.genesis_record.encode().to_vec(),
            context_params: self.genesis_record.params().c().to_vec(),
            address_record: self.address_record.encode(),
            add_entry: self.add_entry.encode()?,
            baseline: self.baseline.encode(),
            join_key_seal: self.join_key_seal.to_vec(),
            founding_confirmations: self.founding_confirmations.encode(),
            checkpoint: self.checkpoint.clone(),
            checkpoint_leaves: self
                .checkpoint_leaves
                .iter()
                .map(|leaf| leaf.encode().map(serde_bytes::ByteBuf::from))
                .collect::<Result<_, _>>()?,
            checkpoint_read_bans: self
                .checkpoint_read_bans
                .iter()
                .copied()
                .map(IdentifierText)
                .collect(),
            contested_branches: self.contested_branches.encode(),
            metadata_snapshot: self.metadata_snapshot.clone(),
        })
    }
}

/// The one comparison of a bundle's length with
/// [`MAX_INVITATION_BUNDLE_BYTES`], which the reader runs before any parse
/// and the writer before it allocates.
const fn check_len(len: usize) -> Result<(), JoinBundleError> {
    if len > MAX_INVITATION_BUNDLE_BYTES {
        return Err(JoinBundleError::TooLong(len));
    }
    Ok(())
}

/// Parses every field of `config` with its codec and runs the bundle's
/// wire checks (§5.12.3.1 "Wire checks"), in field order.
// Stub — see SCP-337: `checkpoint` is not parsed here until the
// `ContextStateSnapshot` codec of SCP-337 reaches this crate.
fn check_fields(config: InvitationBundleConfig) -> Result<InvitationBundle, JoinBundleError> {
    let genesis_record = GenesisRecord::decode(&config.genesis_record, config.context_params)
        .map_err(JoinBundleError::GenesisRecord)?;
    let genesis_hash = genesis_record.genesis_hash();
    if config.context_id != context_id(&genesis_hash) {
        return Err(JoinBundleError::ContextId);
    }
    if config.creator_did != genesis_record.creator() {
        return Err(JoinBundleError::CreatorDid);
    }
    let address_record = ReceivedAddressRecord::decode(&config.address_record)
        .map_err(JoinBundleError::AddressRecord)?;
    let add_entry = AddEntry::decode(&config.add_entry)?;
    let baseline = ReceivedBaselineFrame::decode(genesis_hash, &config.baseline)
        .map_err(JoinBundleError::Baseline)?;
    let join_key_seal = <[u8; JOIN_KEY_GRANT_LEN]>::try_from(config.join_key_seal.as_slice())
        .map_err(|_| JoinBundleError::JoinKeySealLength(config.join_key_seal.len()))?;
    let p_add = baseline.body().p_add();
    let count = config.founding_confirmations.as_slice().len();
    if p_add <= 2 && count != 0 {
        return Err(JoinBundleError::FoundingNotExpected { count, p_add });
    }
    for leaf in &config.checkpoint_leaves {
        leaf.check()?;
    }
    let bans = config.checkpoint_read_bans.len();
    if bans != 0
        && (genesis_record.params().params().mode != ContextMode::Broadcast
            || config.checkpoint.is_empty())
    {
        return Err(JoinBundleError::ReadBansNotExpected { count: bans });
    }
    if config
        .checkpoint_read_bans
        .windows(2)
        .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
    {
        return Err(JoinBundleError::ReadBansOrder);
    }
    Ok(InvitationBundle {
        context_id: config.context_id,
        creator_did: config.creator_did,
        genesis_record,
        address_record,
        add_entry,
        baseline,
        join_key_seal,
        founding_confirmations: config.founding_confirmations,
        checkpoint: config.checkpoint,
        checkpoint_leaves: config.checkpoint_leaves,
        checkpoint_read_bans: config.checkpoint_read_bans,
        contested_branches: config.contested_branches,
        metadata_snapshot: config.metadata_snapshot,
    })
}

/// The bundle's `MessagePack` form: its fourteen fields in §5.12.3.1's
/// order, each byte field a bin.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationBundleWire {
    context_id: String,
    creator_did: IdentifierText,
    #[serde(with = "serde_bytes")]
    genesis_record: Vec<u8>,
    #[serde(with = "serde_bytes")]
    context_params: Vec<u8>,
    #[serde(with = "serde_bytes")]
    address_record: Vec<u8>,
    #[serde(with = "serde_bytes")]
    add_entry: Vec<u8>,
    #[serde(with = "serde_bytes")]
    baseline: Vec<u8>,
    #[serde(with = "serde_bytes")]
    join_key_seal: Vec<u8>,
    #[serde(with = "serde_bytes")]
    founding_confirmations: Vec<u8>,
    #[serde(with = "serde_bytes")]
    checkpoint: Vec<u8>,
    checkpoint_leaves: Vec<serde_bytes::ByteBuf>,
    checkpoint_read_bans: Vec<IdentifierText>,
    #[serde(with = "serde_bytes")]
    contested_branches: Vec<u8>,
    metadata_snapshot: MetadataSnapshot,
}

/// An `io::Write` that counts the bytes written, for the encoder's sizing
/// pass.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(buf.len())
            .ok_or_else(|| std::io::Error::other("bundle length overflows usize"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
pub(in crate::context) mod tests;
#[cfg(test)]
mod vector_tests;
