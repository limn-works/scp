//! Tests of the §5.12.3.1 `InvitationBundle` and its parts
//! (`05-contexts.md` §5.12.3.1, §5.16.6).
//!
//! The bundles are built from Vector 101's genesis record (its fields, each
//! operator's composite signature over its preimage) and `c`, an unsigned
//! baseline frame at `p_add` 2 over Vector 122's key-free fields, an
//! unsigned direct address record and Vector 124's leaf. A bundle at
//! `p_add` 5 carries that baseline's fields in an unsigned frame at
//! position 5, and an authors-group
//! bundle carries Vector 101's record rebuilt over `c` with `mode`
//! `Broadcast`. The Add entry, the join-key seal, the founding confirmations,
//! the checkpoint and the proofs are codec inputs only, since no check here
//! reads a signature or a proof.

use scp_did::{Identifier, NodeUrl};

use super::*;
use crate::context::address_record::{AddressRecord, AddressRecordConfig};
use crate::context::baseline::{BaselineBody, BaselineBodyConfig, BaselineFrame};
use crate::context::chain::{ChainEntry, ChainEntryFields};
use crate::context::genesis::{UnsignedGenesis, UnsignedGenesisFields};
use crate::context::metadata::OperationalMetadata;
use crate::context::metadata::tests::vector_111_structural;
use crate::context::node_address::NodeAddress;
use crate::context::params::VECTOR_111_C;
use crate::context::submission::MAX_ITEM_BYTES;
use crate::context::test_fixtures::{
    fixture, spec_bytes, two_operators, unchecked_signature, vector_101_genesis_hash,
    vector_101_genesis_record, vector_122_baseline_body, vector_122_baseline_fields,
};
use crate::test_kel::{TestResult, wrap_key};

/// §5.12.3.1's fourteen field names, in order.
const BUNDLE_FIELDS: [&str; 14] = [
    "context_id",
    "creator_did",
    "genesis_record",
    "context_params",
    "address_record",
    "add_entry",
    "baseline",
    "join_key_seal",
    "founding_confirmations",
    "checkpoint",
    "checkpoint_leaves",
    "checkpoint_read_bans",
    "contested_branches",
    "metadata_snapshot",
];

fn c() -> TestResult<GenesisParams> {
    Ok(GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec())?)
}

/// Vector 101's genesis record, its operators' composite signatures over
/// its preimage.
fn genesis_bytes() -> TestResult<Vec<u8>> {
    Ok(vector_101_genesis_record()?.encode().to_vec())
}

/// An unsigned baseline frame at position 2, as Vector 122's is at its
/// `p_add`; no check here reads its record signatures.
fn baseline_frame() -> TestResult<Vec<u8>> {
    Ok(BaselineFrame::new(vector_101_genesis_hash()?, vector_122_baseline_body()?).encode())
}

/// An unsigned direct address record of Vector 101's context, carrying two
/// fixture operators' assignments and the first's host wrapping key.
fn address_record() -> TestResult<Vec<u8>> {
    let genesis_hash = vector_101_genesis_hash()?;
    let ops = two_operators(0x10, 0x20)?;
    Ok(AddressRecord::new(AddressRecordConfig {
        genesis_hash,
        sequence: 1,
        suite: 0xF014,
        assignments: vec![
            ops[0].assignment(&genesis_hash, 0)?,
            ops[1].assignment(&genesis_hash, 0)?,
        ],
        host_wrap_key: wrap_key(ops[0].host.1)?,
        route: NodeAddress::direct(NodeUrl::new("wss://node.example.com/scp/v1")?),
    })?
    .encode())
}

/// An unsigned chain entry at `position`, then `BE32(len(item)) ‖ item`.
fn add_entry(position: u64, item: &[u8]) -> TestResult<Vec<u8>> {
    let entry = ChainEntry::new(ChainEntryFields {
        genesis_hash: vector_101_genesis_hash()?,
        position,
        item_hash: fixture("add item"),
        previous_hash: fixture("add previous"),
    })?;
    let mut out = entry.encode();
    out.extend_from_slice(&u32::try_from(item.len())?.to_be_bytes());
    out.extend_from_slice(item);
    Ok(out)
}

/// A founding confirmation of the operator `[n; 32]`, whose signature
/// field verifies under nothing.
fn confirmation(n: u8) -> TestResult<FoundingConfirmation> {
    Ok(FoundingConfirmation {
        operator: Identifier::from_bytes([n; 32]),
        key_state_head: fixture("confirming key state head"),
        entry_digest_2: fixture("founding entry digest 2"),
        signature: unchecked_signature()?,
    })
}

/// Vector 124's leaf, 271 bytes, as Vector 147 prints it.
fn vector_124_leaf() -> TestResult<Vec<u8>> {
    spec_bytes("leaf (271 bytes):")
}

/// Vector 124's leaf at `leaf_index` in a six-leaf tree, with a three-hash
/// path whose first hash is `[n; 32]`.
fn leaf(n: u8, leaf_index: u64) -> TestResult<CheckpointLeaf> {
    Ok(CheckpointLeaf {
        leaf: ReceivedLeaf::decode(&vector_124_leaf()?)?,
        proof: InclusionPath {
            leaf_index,
            tree_size: 6,
            path: vec![[n; 32], fixture("path 1"), fixture("path 2")],
        },
    })
}

/// The baseline's fields in an unsigned frame at `p_add` 5.
fn baseline_at_p_add_5() -> TestResult<Vec<u8>> {
    let genesis_hash = vector_101_genesis_hash()?;
    let body = BaselineBody::new(BaselineBodyConfig {
        p_add: 5,
        entry_digest: fixture("entry digest 5"),
        fields: vector_122_baseline_fields()?,
    })?;
    Ok(BaselineFrame::new(genesis_hash, body).encode())
}

/// A bundle with `p_add` 2, so no founding confirmations, a 40-byte
/// checkpoint, three leaves and no `read_bans`.
pub(in crate::context) fn config() -> TestResult<InvitationBundleConfig> {
    let genesis_record = genesis_bytes()?;
    let genesis = GenesisRecord::decode(&genesis_record, c()?)?;
    Ok(InvitationBundleConfig {
        context_id: context_id(&genesis.genesis_hash()),
        creator_did: genesis.creator(),
        genesis_record,
        context_params: c()?,
        address_record: address_record()?,
        add_entry: add_entry(5, b"add item 5")?,
        baseline: baseline_frame()?,
        join_key_seal: vec![0x5a; JOIN_KEY_GRANT_LEN],
        founding_confirmations: FoundingConfirmations::default(),
        checkpoint: vec![0xc0; 40],
        checkpoint_leaves: vec![leaf(3, 3)?, leaf(4, 4)?, leaf(5, 5)?],
        checkpoint_read_bans: Vec::new(),
        contested_branches: ContestedBranches::default(),
        metadata_snapshot: MetadataSnapshot {
            structural: vector_111_structural()?,
            operational: OperationalMetadata::default(),
        },
    })
}

/// `config()` at `p_add` 5, with two confirmations given in descending
/// order.
fn founding_config() -> TestResult<InvitationBundleConfig> {
    let mut config = config()?;
    config.baseline = baseline_at_p_add_5()?;
    config.founding_confirmations =
        FoundingConfirmations::new(vec![confirmation(2)?, confirmation(1)?])?;
    Ok(config)
}

/// `config()` in a broadcast context: Vector 101's record rebuilt over `c`
/// with `mode` `Broadcast`, whose built-in roles keep the operators' roles
/// (§5.5.1), signed as Vector 101 is, since no check here reads a
/// signature.
fn broadcast_config() -> TestResult<InvitationBundleConfig> {
    let text = VECTOR_111_C.replace(r#""mode":"Encrypted""#, r#""mode":"Broadcast""#);
    assert_ne!(text, VECTOR_111_C);
    let params = GenesisParams::from_wire(text.into_bytes())?;
    assert_eq!(params.params().mode, ContextMode::Broadcast);
    let genesis = GenesisRecord::decode(&genesis_bytes()?, c()?)?;
    let record = UnsignedGenesis::new(UnsignedGenesisFields {
        operator_set: *genesis.operator_set(),
        params: params.clone(),
        operators: genesis.operators().to_vec(),
        creator: genesis.creator(),
        pair_digest: genesis.pair_digest(),
        predecessor: genesis.predecessor().copied(),
        created_at_secs: genesis.created_at_secs(),
        nonce: genesis.nonce(),
    })?
    .into_record(genesis.signatures().to_vec(), genesis.consent().cloned())?;
    let mut config = config()?;
    config.context_id = context_id(&record.genesis_hash());
    config.genesis_record = record.encode().to_vec();
    config.context_params = params;
    config.metadata_snapshot.structural.mode = ContextMode::Broadcast;
    Ok(config)
}

/// Three identifiers, ascending.
fn bans() -> Vec<Identifier> {
    [1u8, 2, 3]
        .map(|n| Identifier::from_bytes([n; 32]))
        .to_vec()
}

/// `config` decodes from its encoding to itself, and its decoding encodes
/// to the same bytes.
fn assert_round_trips(config: InvitationBundleConfig) -> TestResult {
    let bundle = InvitationBundle::new(config)?;
    let bytes = bundle.to_wire_bytes()?;
    let decoded = InvitationBundle::from_wire_bytes(&bytes)?;
    assert_eq!(decoded, bundle);
    assert_eq!(*decoded.to_wire_bytes()?, *bytes);
    Ok(())
}

/// The top-level map of `bytes`.
fn top_map(bytes: &[u8]) -> TestResult<Vec<(rmpv::Value, rmpv::Value)>> {
    match rmpv::decode::read_value(&mut &bytes[..])? {
        rmpv::Value::Map(entries) => Ok(entries),
        _ => Err("the bundle is not a map".into()),
    }
}

/// The keys of the top-level map of `bytes`, in order.
fn top_keys(bytes: &[u8]) -> TestResult<Vec<String>> {
    top_map(bytes)?
        .into_iter()
        .map(|(key, _)| {
            key.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "a key is not a string".into())
        })
        .collect()
}

fn encoded(map: Vec<(rmpv::Value, rmpv::Value)>) -> TestResult<Vec<u8>> {
    let mut out = Vec::new();
    rmpv::encode::write_value(&mut out, &rmpv::Value::Map(map))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Criterion 4
// ---------------------------------------------------------------------------

#[test]
fn bundle_round_trips_with_snapshot() -> TestResult {
    assert_round_trips(config()?)
}

#[test]
fn bundle_round_trips_without_snapshot_leaves_from_zero() -> TestResult {
    let mut config = config()?;
    config.checkpoint = Vec::new();
    config.checkpoint_leaves = (0u8..4)
        .map(|n| leaf(n, u64::from(n)))
        .collect::<TestResult<_>>()?;
    assert_round_trips(config)
}

#[test]
fn bundle_round_trips_with_founding_confirmations() -> TestResult {
    let config = founding_config()?;
    let bundle = InvitationBundle::new(config.clone())?;
    assert_eq!(
        bundle.founding_confirmations().as_slice(),
        [confirmation(1)?, confirmation(2)?]
    );
    assert_round_trips(config)
}

#[test]
fn authors_group_bundle_round_trips_with_read_bans() -> TestResult {
    let mut config = broadcast_config()?;
    config.checkpoint_read_bans = bans();
    assert_round_trips(config)
}

/// Every bundle `new` accepts, a leaf with a 255-hash proof included, reads
/// back from its bytes to itself: the reader refuses no value `new` accepts.
#[test]
fn reader_accepts_every_bundle_new_accepts() -> TestResult {
    let mut longest = config()?;
    longest.checkpoint_leaves[0].proof.path = vec![[7; 32]; 255];
    let mut bans_config = broadcast_config()?;
    bans_config.checkpoint_read_bans = bans();
    let mut no_snapshot = config()?;
    no_snapshot.checkpoint = Vec::new();
    for config in [
        config()?,
        founding_config()?,
        broadcast_config()?,
        bans_config,
        longest,
        no_snapshot,
    ] {
        assert_round_trips(config)?;
    }
    Ok(())
}

/// §5.12.3.1 has `founding_confirmations` `BE32(0)` when `p_add` is 2 or
/// less. `new` refuses confirmations at Vector 122's `p_add` 2, and so does
/// the reader, over a `p_add` 5 bundle's bytes with its baseline swapped for
/// Vector 122's.
#[test]
fn founding_confirmations_rejected_at_p_add_2() -> TestResult {
    let mut config = founding_config()?;
    config.baseline = baseline_frame()?;
    assert_eq!(
        InvitationBundle::new(config),
        Err(JoinBundleError::FoundingNotExpected { count: 2, p_add: 2 })
    );
    let bytes = InvitationBundle::new(founding_config()?)?.to_wire_bytes()?;
    let mut map = top_map(&bytes)?;
    let baseline = map
        .iter_mut()
        .find(|(key, _)| key.as_str() == Some("baseline"))
        .ok_or("no baseline")?;
    baseline.1 = rmpv::Value::Binary(baseline_frame()?);
    assert_eq!(
        InvitationBundle::from_wire_bytes(&encoded(map)?),
        Err(JoinBundleError::FoundingNotExpected { count: 2, p_add: 2 })
    );
    Ok(())
}

/// §5.12.3.1 has `checkpoint_read_bans` empty outside a broadcast authors
/// group, and a `read_bans` set comes with the snapshot that holds its root:
/// `new` refuses bans in an encrypted context and in a broadcast bundle with
/// no checkpoint, and the reader refuses an encrypted bundle's bytes with
/// bans written in.
#[test]
fn read_bans_rejected_outside_an_authors_group_checkpoint() -> TestResult {
    let mut encrypted = config()?;
    encrypted.checkpoint_read_bans = bans();
    assert_eq!(
        InvitationBundle::new(encrypted),
        Err(JoinBundleError::ReadBansNotExpected { count: 3 })
    );
    let mut no_checkpoint = broadcast_config()?;
    no_checkpoint.checkpoint = Vec::new();
    no_checkpoint.checkpoint_read_bans = bans();
    assert_eq!(
        InvitationBundle::new(no_checkpoint),
        Err(JoinBundleError::ReadBansNotExpected { count: 3 })
    );
    let bytes = InvitationBundle::new(config()?)?.to_wire_bytes()?;
    let mut map = top_map(&bytes)?;
    let slot = map
        .iter_mut()
        .find(|(key, _)| key.as_str() == Some("checkpoint_read_bans"))
        .ok_or("no checkpoint_read_bans")?;
    let texts = bans()
        .into_iter()
        .map(|ban| {
            let bytes = rmp_serde::to_vec_named(&IdentifierText(ban))?;
            Ok(rmpv::decode::read_value(&mut &bytes[..])?)
        })
        .collect::<TestResult<Vec<_>>>()?;
    slot.1 = rmpv::Value::Array(texts);
    assert_eq!(
        InvitationBundle::from_wire_bytes(&encoded(map)?),
        Err(JoinBundleError::ReadBansNotExpected { count: 3 })
    );
    Ok(())
}

/// §5.16.6 names the bundle's parts in an order that is a subsequence of
/// these keys, so the key order decides "encodes in §5.16.6 order".
#[test]
fn join_bundle_fields_in_spec_order() -> TestResult {
    let bytes = InvitationBundle::new(config()?)?.to_wire_bytes()?;
    assert_eq!(top_keys(&bytes)?, BUNDLE_FIELDS);
    Ok(())
}

#[test]
fn founding_confirmations_sorted_by_operator() -> TestResult {
    let confirmations = FoundingConfirmations::new(vec![confirmation(9)?, confirmation(4)?])?;
    assert_eq!(
        confirmations.as_slice(),
        [confirmation(4)?, confirmation(9)?]
    );
    assert_eq!(
        FoundingConfirmations::decode(&confirmations.encode())?,
        confirmations
    );
    Ok(())
}

/// `BE32(count)`, then the confirmations of `operators` in the order given.
fn raw_confirmations(count: u32, operators: &[u8]) -> TestResult<Vec<u8>> {
    let mut out = count.to_be_bytes().to_vec();
    for &n in operators {
        out.extend_from_slice(&confirmation(n)?.encode());
    }
    Ok(out)
}

#[test]
fn founding_confirmations_rejected_unsorted() -> TestResult {
    assert_eq!(
        FoundingConfirmations::decode(&raw_confirmations(2, &[2, 1])?),
        Err(JoinBundleError::FoundingOrder)
    );
    Ok(())
}

#[test]
fn founding_confirmations_rejected_duplicate() -> TestResult {
    assert_eq!(
        FoundingConfirmations::decode(&raw_confirmations(2, &[1, 1])?),
        Err(JoinBundleError::FoundingDuplicate)
    );
    assert_eq!(
        FoundingConfirmations::new(vec![confirmation(1)?, confirmation(1)?]),
        Err(JoinBundleError::FoundingDuplicate)
    );
    Ok(())
}

/// A count of 9 is refused before any confirmation byte is read, so 9
/// confirmations' bytes are not needed; `new` refuses 9 confirmations,
/// and 8, one per operator of the largest set, decode.
#[test]
fn founding_confirmations_rejected_nine() -> TestResult {
    assert_eq!(
        FoundingConfirmations::decode(&raw_confirmations(9, &[])?),
        Err(JoinBundleError::FoundingCount(9))
    );
    let nine: Vec<u8> = (1..=9).collect();
    assert_eq!(
        FoundingConfirmations::new(
            nine.iter()
                .map(|&n| confirmation(n))
                .collect::<TestResult<_>>()?
        ),
        Err(JoinBundleError::FoundingCount(9))
    );
    let eight = FoundingConfirmations::decode(&raw_confirmations(8, &nine[..8])?)?;
    assert_eq!(eight.encode().len(), 4 + 8 * FOUNDING_CONFIRMATION_LEN);
    Ok(())
}

#[test]
fn founding_confirmations_rejected_truncated_and_trailing() -> TestResult {
    let mut short = raw_confirmations(2, &[1, 2])?;
    short.pop();
    assert_eq!(
        FoundingConfirmations::decode(&short),
        Err(JoinBundleError::FoundingTruncated)
    );
    let mut long = raw_confirmations(1, &[1])?;
    long.push(0);
    assert_eq!(
        FoundingConfirmations::decode(&long),
        Err(JoinBundleError::FoundingTrailingBytes(1))
    );
    assert_eq!(
        FoundingConfirmations::decode(&[0, 0, 0]),
        Err(JoinBundleError::FoundingTruncated)
    );
    Ok(())
}

#[test]
fn read_bans_rejected_unsorted() -> TestResult {
    for bans in [[2u8, 1], [1, 1]] {
        let mut config = broadcast_config()?;
        config.checkpoint_read_bans = bans.map(|n| Identifier::from_bytes([n; 32])).to_vec();
        assert_eq!(
            InvitationBundle::new(config),
            Err(JoinBundleError::ReadBansOrder)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 5
// ---------------------------------------------------------------------------

#[test]
fn invitation_bundle_has_spec_field_order() -> TestResult {
    let bytes = InvitationBundle::new(config()?)?.to_wire_bytes()?;
    let keys = top_keys(&bytes)?;
    assert_eq!(keys, BUNDLE_FIELDS);
    for absent in ["welcome_message", "relay_urls", "key_material", "signature"] {
        assert!(!keys.iter().any(|key| key == absent), "{absent}");
    }
    let leaves = top_map(&bytes)?
        .into_iter()
        .find(|(key, _)| key.as_str() == Some("checkpoint_leaves"))
        .ok_or("no checkpoint_leaves")?
        .1;
    let first = leaves
        .as_array()
        .and_then(|leaves| leaves.first())
        .and_then(rmpv::Value::as_slice)
        .ok_or("checkpoint_leaves holds no bin")?;
    assert_eq!(CheckpointLeaf::decode(first)?, leaf(3, 3)?);
    Ok(())
}

#[test]
fn checkpoint_leaf_round_trips() -> TestResult {
    let leaf = leaf(7, 2)?;
    let bytes = leaf.encode()?;
    assert_eq!(bytes.len(), 4 + 271 + 8 + 8 + 1 + 3 * 32);
    assert_eq!(&bytes[..4], &271u32.to_be_bytes());
    assert_eq!(&bytes[4..275], vector_124_leaf()?);
    assert_eq!(CheckpointLeaf::decode(&bytes)?, leaf);
    Ok(())
}

/// The reader runs the §9.5.2 leaf codec on each leaf: 30 bytes of 7, a
/// `MessagePack` integer and no `Event` array, are refused as malformed.
#[test]
fn checkpoint_leaf_runs_leaf_codec() -> TestResult {
    let mut bytes = 30u32.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[7; 30]);
    leaf(7, 2)?
        .proof
        .write(&mut bytes)
        .map_err(|_| "a three-hash path writes")?;
    assert_eq!(
        CheckpointLeaf::decode(&bytes),
        Err(JoinBundleError::Leaf(LeafError::Malformed))
    );
    Ok(())
}

#[test]
fn checkpoint_leaf_rejects_short_proof() -> TestResult {
    let mut bytes = leaf(7, 2)?.encode()?;
    bytes.truncate(bytes.len() - 32);
    assert_eq!(
        CheckpointLeaf::decode(&bytes),
        Err(JoinBundleError::LeafTruncated)
    );
    Ok(())
}

#[test]
fn checkpoint_leaf_rejects_trailing_bytes() -> TestResult {
    let mut bytes = leaf(7, 2)?.encode()?;
    bytes.push(0);
    assert_eq!(
        CheckpointLeaf::decode(&bytes),
        Err(JoinBundleError::LeafTrailingBytes(1))
    );
    Ok(())
}

/// A 256-hash proof is neither written nor accepted by `new`, which runs
/// the writer's own check.
#[test]
fn checkpoint_leaf_with_256_hashes_is_not_written() -> TestResult {
    let mut leaf = leaf(7, 2)?;
    leaf.proof.path = vec![[0; 32]; 256];
    assert_eq!(leaf.encode(), Err(JoinBundleError::LeafTooLong));
    let mut config = config()?;
    config.checkpoint_leaves[1] = leaf;
    assert_eq!(
        InvitationBundle::new(config),
        Err(JoinBundleError::LeafTooLong)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The wire checks of §5.12.3.1
// ---------------------------------------------------------------------------

#[test]
fn bundle_rejects_foreign_context_id() -> TestResult {
    let mut config = config()?;
    config.context_id = context_id(&fixture("another genesis"));
    assert_eq!(
        InvitationBundle::new(config),
        Err(JoinBundleError::ContextId)
    );
    Ok(())
}

#[test]
fn bundle_rejects_creator_not_genesis_creator() -> TestResult {
    let mut config = config()?;
    config.creator_did = Identifier::from_bytes([0xee; 32]);
    assert_eq!(
        InvitationBundle::new(config),
        Err(JoinBundleError::CreatorDid)
    );
    Ok(())
}

/// The item length is compared with `MAX_ITEM_BYTES` before any item byte
/// is read: over a 10-byte item, a length at or below the bound reads past
/// the end and one above it is refused by length.
#[test]
fn add_entry_item_length_checked_before_read() -> TestResult {
    let header = add_entry(5, b"")?;
    let header = &header[..header.len() - 4];
    for (len, refusal) in [
        (MAX_ITEM_BYTES - 1, JoinBundleError::AddEntryTruncated),
        (MAX_ITEM_BYTES, JoinBundleError::AddEntryTruncated),
        (
            MAX_ITEM_BYTES + 1,
            JoinBundleError::AddItemTooLong(MAX_ITEM_BYTES + 1),
        ),
    ] {
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&u32::try_from(len)?.to_be_bytes());
        bytes.extend_from_slice(&[0; 10]);
        assert_eq!(AddEntry::decode(&bytes), Err(refusal));
    }
    Ok(())
}

#[test]
fn add_entry_round_trips_and_refuses_trailing_bytes() -> TestResult {
    let bytes = add_entry(5, b"add item 5")?;
    let entry = AddEntry::decode(&bytes)?;
    assert_eq!(entry.item(), b"add item 5");
    assert_eq!(entry.entry().fields().position, 5);
    assert_eq!(entry.encode()?, bytes);
    let mut long = bytes;
    long.push(0);
    assert_eq!(
        AddEntry::decode(&long),
        Err(JoinBundleError::AddEntryTrailingBytes(1))
    );
    Ok(())
}

/// A chain entry the bundle carries runs the chain codec, here its
/// position-0 founding check. `ChainEntry::new` refuses a position-0 header
/// whose item is not the genesis record, so the bytes are a position-1
/// entry whose `BE64(position)`, bytes 32 to 40, is overwritten with 0.
#[test]
fn add_entry_runs_chain_entry_codec() -> TestResult {
    let mut bytes = add_entry(1, b"item")?;
    bytes[32..40].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(
        AddEntry::decode(&bytes),
        Err(JoinBundleError::AddEntry(ChainError::FoundingEntry))
    );
    Ok(())
}

/// PQ-007 criterion 3: the seal is `enc` (1,665) ‖ `ct` (48), so one byte
/// either side of 1,713 puts `enc` at 1,664 or 1,666 bytes and is refused;
/// the positive control builds the bundle with its 1,713-byte seal.
#[test]
fn join_key_seal_wrong_length_rejected() -> TestResult {
    let accepted = InvitationBundle::new(config()?)?;
    assert_eq!(accepted.join_key_seal().len(), JOIN_KEY_GRANT_LEN);
    for len in [JOIN_KEY_GRANT_LEN - 1, JOIN_KEY_GRANT_LEN + 1] {
        let mut config = config()?;
        config.join_key_seal = vec![0; len];
        assert_eq!(
            InvitationBundle::new(config),
            Err(JoinBundleError::JoinKeySealLength(len))
        );
    }
    Ok(())
}

#[test]
fn bundle_rejects_field_codec_failures() -> TestResult {
    let mut genesis = config()?;
    genesis.genesis_record.pop();
    assert!(matches!(
        InvitationBundle::new(genesis),
        Err(JoinBundleError::GenesisRecord(_))
    ));
    let mut address = config()?;
    address.address_record.pop();
    assert!(matches!(
        InvitationBundle::new(address),
        Err(JoinBundleError::AddressRecord(_))
    ));
    let mut baseline = config()?;
    baseline.baseline.pop();
    assert!(matches!(
        InvitationBundle::new(baseline),
        Err(JoinBundleError::Baseline(_))
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// The reader's one encoding and its bound
// ---------------------------------------------------------------------------

/// Two fields swapped decode to the same bundle, whose encoding is other
/// bytes, so the reader refuses them.
#[test]
fn bundle_rejects_reordered_fields() -> TestResult {
    let bytes = InvitationBundle::new(config()?)?.to_wire_bytes()?;
    let mut map = top_map(&bytes)?;
    map.swap(0, 1);
    assert_eq!(
        InvitationBundle::from_wire_bytes(&encoded(map)?),
        Err(JoinBundleError::NonCanonical)
    );
    Ok(())
}

#[test]
fn bundle_rejects_unknown_and_missing_fields() -> TestResult {
    let bytes = InvitationBundle::new(config()?)?.to_wire_bytes()?;
    let mut extra = top_map(&bytes)?;
    extra.push(("welcome_message".into(), rmpv::Value::Binary(vec![1])));
    assert_eq!(
        InvitationBundle::from_wire_bytes(&encoded(extra)?),
        Err(JoinBundleError::Wire)
    );
    let mut missing = top_map(&bytes)?;
    missing.pop();
    assert_eq!(
        InvitationBundle::from_wire_bytes(&encoded(missing)?),
        Err(JoinBundleError::Wire)
    );
    assert_eq!(
        InvitationBundle::from_wire_bytes(b"\xc1"),
        Err(JoinBundleError::Wire)
    );
    Ok(())
}

/// The reader runs `c`'s own acceptance checks on `context_params`.
#[test]
fn bundle_rejects_unaccepted_context_params() -> TestResult {
    let bytes = InvitationBundle::new(config()?)?.to_wire_bytes()?;
    let mut map = top_map(&bytes)?;
    let params = map
        .iter_mut()
        .find(|(key, _)| key.as_str() == Some("context_params"))
        .ok_or("no context_params")?;
    params.1 = rmpv::Value::Binary(b"{}".to_vec());
    assert!(matches!(
        InvitationBundle::from_wire_bytes(&encoded(map)?),
        Err(JoinBundleError::ContextParams(_))
    ));
    Ok(())
}

#[test]
fn bundle_length_bound_is_the_carrier_bound() {
    assert_eq!(
        MAX_INVITATION_BUNDLE_BYTES,
        MAX_BUNDLE_CHUNKS as usize * MAX_RECORD_CHUNK_BYTES
    );
    assert_eq!(check_len(MAX_INVITATION_BUNDLE_BYTES), Ok(()));
    assert_eq!(
        check_len(MAX_INVITATION_BUNDLE_BYTES + 1),
        Err(JoinBundleError::TooLong(MAX_INVITATION_BUNDLE_BYTES + 1))
    );
}

/// The accessors return the fields the bundle was built from; `c` is the
/// genesis record's.
#[test]
fn accessors_return_built_fields() -> TestResult {
    let config = config()?;
    let bundle = InvitationBundle::new(config.clone())?;
    assert_eq!(bundle.context_id(), config.context_id);
    assert_eq!(bundle.creator_did(), config.creator_did);
    assert_eq!(bundle.genesis_record().encode(), config.genesis_record);
    assert_eq!(bundle.context_params(), &config.context_params);
    assert_eq!(bundle.address_record().encode(), config.address_record);
    assert_eq!(bundle.add_entry().encode()?, config.add_entry);
    assert_eq!(bundle.baseline().encode(), config.baseline);
    assert_eq!(bundle.join_key_seal().as_slice(), config.join_key_seal);
    assert_eq!(
        bundle.founding_confirmations(),
        &config.founding_confirmations
    );
    assert_eq!(bundle.checkpoint(), config.checkpoint);
    assert_eq!(bundle.checkpoint_leaves(), config.checkpoint_leaves);
    assert_eq!(bundle.checkpoint_read_bans(), config.checkpoint_read_bans);
    assert_eq!(bundle.contested_branches(), &config.contested_branches);
    assert_eq!(bundle.metadata_snapshot(), &config.metadata_snapshot);
    Ok(())
}

// ---------------------------------------------------------------------------
// `contested_branches` (§5.12.3.1, "Contested branches"; SCP-403)
// ---------------------------------------------------------------------------

/// `count` one-event key-event frames, each the head event of a distinct
/// branch of one identity after event 1, in ascending byte order of their
/// head digests: the order the field gives one position's branches.
fn ascending_heads(count: u8) -> TestResult<Vec<Vec<u8>>> {
    let prefix = crate::test_kel::incept(1, 2, 3)?.rotate(10)?;
    let mut heads = (0..count)
        .map(|seed| {
            let branch = prefix.clone().rotate(seed.wrapping_add(40))?;
            let last = branch.units().len().saturating_sub(1);
            let unit = branch.units().get(last).ok_or("an empty log")?;
            let frame = crate::node::key_events::encode_key_event_frame(
                &branch.identifier,
                u64::try_from(last)?,
                &[unit.as_slice()],
            )?;
            Ok((branch.head, frame))
        })
        .collect::<TestResult<Vec<_>>>()?;
    heads.sort();
    Ok(heads.into_iter().map(|(_, frame)| frame).collect())
}

/// Two branches of one identifier, in ascending order of their heads, the
/// second carrying two frames.
fn branches() -> TestResult<ContestedBranches> {
    let heads = ascending_heads(3)?;
    let [f0, f1, f2] = <[Vec<u8>; 3]>::try_from(heads).map_err(|_| "three frames")?;
    Ok(ContestedBranches::new(vec![(
        Identifier::from_bytes([0x31; 32]),
        vec![vec![f0], vec![f2, f1]],
    )])?)
}

/// A bundle carrying branch frames round-trips with them, and an empty
/// field is the empty bin.
#[test]
fn bundle_round_trips_with_contested_branches() -> TestResult {
    // One `branches()` value: composite signing is randomized, so a second
    // call carries other key-event signatures.
    let branches = branches()?;
    let mut config = config()?;
    config.contested_branches = branches.clone();
    assert_round_trips(config.clone())?;
    let bytes = InvitationBundle::new(config)?.to_wire_bytes()?;
    assert_eq!(
        InvitationBundle::from_wire_bytes(&bytes)?.contested_branches(),
        &branches
    );
    let empty = InvitationBundle::new(self::config()?)?.to_wire_bytes()?;
    let slot = top_map(&empty)?
        .into_iter()
        .find(|(key, _)| key.as_str() == Some("contested_branches"))
        .ok_or("no contested_branches")?;
    assert_eq!(slot.1, rmpv::Value::Binary(Vec::new()));
    Ok(())
}

/// The reader runs the field's wire checks: bytes that end early, and a
/// branch with no frame, are refused.
#[test]
fn reader_refuses_a_malformed_contested_branches() -> TestResult {
    let bytes = InvitationBundle::new(config()?)?.to_wire_bytes()?;
    let mut encoded_field = branches()?.encode();
    let cut = encoded_field.len() - 1;
    let mut no_frame = Identifier::from_bytes([0x31; 32]).to_string().into_bytes();
    let mut prefixed = u32::try_from(no_frame.len())?.to_be_bytes().to_vec();
    prefixed.append(&mut no_frame);
    prefixed.extend_from_slice(&1u32.to_be_bytes());
    prefixed.extend_from_slice(&0u32.to_be_bytes());
    encoded_field.truncate(cut);
    for (field, expected) in [
        (encoded_field, None),
        (
            prefixed,
            Some(ContestedBranchesError::EmptyBranch {
                identifier: Identifier::from_bytes([0x31; 32]),
            }),
        ),
    ] {
        let mut map = top_map(&bytes)?;
        let slot = map
            .iter_mut()
            .find(|(key, _)| key.as_str() == Some("contested_branches"))
            .ok_or("no contested_branches")?;
        slot.1 = rmpv::Value::Binary(field);
        let refused = InvitationBundle::from_wire_bytes(&encoded(map)?);
        match expected {
            Some(error) => assert_eq!(refused, Err(JoinBundleError::ContestedBranches(error))),
            None => assert!(
                matches!(
                    refused,
                    Err(JoinBundleError::ContestedBranches(
                        ContestedBranchesError::Truncated { .. }
                    ))
                ),
                "{refused:?}"
            ),
        }
    }
    Ok(())
}
