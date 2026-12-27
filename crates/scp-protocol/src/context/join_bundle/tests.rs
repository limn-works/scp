//! Tests of the §5.12.3.1 `InvitationBundle` and its parts
//! (`05-contexts.md` §5.12.3.1, §5.16.6).
//!
//! The bundles are built from Vector 101's genesis record and `c`, the
//! Vector 111 baseline frame of Vector 122 and Vector 118's direct address
//! record; the Add entry, the join-key seal, the founding confirmations and
//! the checkpoint values are codec inputs only, since no check here reads
//! a signature or a proof.

use scp_did::Identifier;

use super::*;
use crate::context::chain::{ChainEntry, ChainEntryFields};
use crate::context::metadata::OperationalMetadata;
use crate::context::metadata::tests::vector_111_structural;
use crate::context::params::VECTOR_111_C;
use crate::context::submission::MAX_ITEM_BYTES;
use crate::context::test_fixtures::{
    VECTOR_118_DIRECT_RECORD, fixture, spec_bytes, vector_101_genesis_hash,
};
use crate::test_kel::TestResult;

/// §5.12.3.1's thirteen field names, in order.
const BUNDLE_FIELDS: [&str; 13] = [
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
    "metadata_snapshot",
];

fn c() -> TestResult<GenesisParams> {
    Ok(GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec())?)
}

/// Vector 122's baseline frame at position 2.
fn baseline_frame() -> TestResult<Vec<u8>> {
    spec_bytes("baseline frame, position 2 (3044 bytes):")
}

/// Vector 101's genesis record, the baseline's field 0.
fn genesis_bytes() -> TestResult<Vec<u8>> {
    let frame = ReceivedBaselineFrame::decode(vector_101_genesis_hash()?, &baseline_frame()?)?;
    Ok(frame.body().fields().genesis_record.clone())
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

/// A founding confirmation of the operator `[n; 32]`.
fn confirmation(n: u8) -> FoundingConfirmation {
    FoundingConfirmation {
        operator: Identifier::from_bytes([n; 32]),
        key_state_head: fixture("confirming key state head"),
        entry_digest_2: fixture("founding entry digest 2"),
        signature: [n; FOUNDING_CONFIRMATION_LEN - 96],
    }
}

/// A leaf of `n` repeated 30 times at `leaf_index` in a six-leaf tree, with
/// a three-hash path.
fn leaf(n: u8, leaf_index: u64) -> CheckpointLeaf {
    CheckpointLeaf {
        leaf: vec![n; 30],
        proof: InclusionPath {
            leaf_index,
            tree_size: 6,
            path: vec![[n; 32], fixture("path 1"), fixture("path 2")],
        },
    }
}

/// A bundle with `p_add` 5, two confirmations given in descending order, a
/// 40-byte checkpoint, three leaves and no `read_bans`.
fn config() -> TestResult<InvitationBundleConfig> {
    let genesis = GenesisRecord::decode(&genesis_bytes()?, c()?)?;
    Ok(InvitationBundleConfig {
        context_id: context_id(&genesis.genesis_hash()),
        creator_did: genesis.creator(),
        genesis_record: genesis_bytes()?,
        context_params: c()?,
        address_record: hex::decode(VECTOR_118_DIRECT_RECORD)?,
        add_entry: add_entry(5, b"add item 5")?,
        baseline: baseline_frame()?,
        join_key_seal: vec![0x5a; JOIN_KEY_GRANT_LEN],
        founding_confirmations: FoundingConfirmations::new(vec![confirmation(2), confirmation(1)])?,
        checkpoint: vec![0xc0; 40],
        checkpoint_leaves: vec![leaf(3, 3), leaf(4, 4), leaf(5, 5)],
        checkpoint_read_bans: Vec::new(),
        metadata_snapshot: MetadataSnapshot {
            structural: vector_111_structural()?,
            operational: OperationalMetadata::default(),
        },
    })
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
    config.checkpoint_leaves = (0u8..4).map(|n| leaf(n, u64::from(n))).collect();
    assert_round_trips(config)
}

#[test]
fn authors_group_bundle_round_trips_with_read_bans() -> TestResult {
    let mut config = config()?;
    config.checkpoint_read_bans = [1u8, 2, 3]
        .map(|n| Identifier::from_bytes([n; 32]))
        .to_vec();
    assert_round_trips(config)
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
    let confirmations = FoundingConfirmations::new(vec![confirmation(9), confirmation(4)])?;
    assert_eq!(confirmations.as_slice(), [confirmation(4), confirmation(9)]);
    assert_eq!(
        FoundingConfirmations::decode(&confirmations.encode())?,
        confirmations
    );
    Ok(())
}

/// `BE32(count)`, then the confirmations of `operators` in the order given.
fn raw_confirmations(count: u32, operators: &[u8]) -> Vec<u8> {
    let mut out = count.to_be_bytes().to_vec();
    for &n in operators {
        out.extend_from_slice(&confirmation(n).encode());
    }
    out
}

#[test]
fn founding_confirmations_rejected_unsorted() {
    assert_eq!(
        FoundingConfirmations::decode(&raw_confirmations(2, &[2, 1])),
        Err(JoinBundleError::FoundingOrder)
    );
}

#[test]
fn founding_confirmations_rejected_duplicate() {
    assert_eq!(
        FoundingConfirmations::decode(&raw_confirmations(2, &[1, 1])),
        Err(JoinBundleError::FoundingDuplicate)
    );
    assert_eq!(
        FoundingConfirmations::new(vec![confirmation(1), confirmation(1)]),
        Err(JoinBundleError::FoundingDuplicate)
    );
}

/// A count of 17 is refused before any confirmation byte is read, so 17
/// confirmations' bytes are not needed; `new` refuses 17 confirmations.
#[test]
fn founding_confirmations_rejected_seventeen() {
    assert_eq!(
        FoundingConfirmations::decode(&raw_confirmations(17, &[])),
        Err(JoinBundleError::FoundingCount(17))
    );
    let seventeen: Vec<u8> = (1..=17).collect();
    assert_eq!(
        FoundingConfirmations::new(seventeen.iter().map(|&n| confirmation(n)).collect()),
        Err(JoinBundleError::FoundingCount(17))
    );
    assert!(FoundingConfirmations::decode(&raw_confirmations(16, &seventeen[..16])).is_ok());
}

#[test]
fn founding_confirmations_rejected_truncated_and_trailing() {
    let mut short = raw_confirmations(2, &[1, 2]);
    short.pop();
    assert_eq!(
        FoundingConfirmations::decode(&short),
        Err(JoinBundleError::FoundingTruncated)
    );
    let mut long = raw_confirmations(1, &[1]);
    long.push(0);
    assert_eq!(
        FoundingConfirmations::decode(&long),
        Err(JoinBundleError::FoundingTrailingBytes(1))
    );
    assert_eq!(
        FoundingConfirmations::decode(&[0, 0, 0]),
        Err(JoinBundleError::FoundingTruncated)
    );
}

#[test]
fn read_bans_rejected_unsorted() -> TestResult {
    for bans in [[2u8, 1], [1, 1]] {
        let mut config = config()?;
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
    assert_eq!(CheckpointLeaf::decode(first)?, leaf(3, 3));
    Ok(())
}

#[test]
fn checkpoint_leaf_round_trips() -> TestResult {
    let leaf = leaf(7, 2);
    let bytes = leaf.encode()?;
    assert_eq!(bytes.len(), 4 + 30 + 8 + 8 + 1 + 3 * 32);
    assert_eq!(&bytes[..4], &30u32.to_be_bytes());
    assert_eq!(CheckpointLeaf::decode(&bytes)?, leaf);
    Ok(())
}

#[test]
fn checkpoint_leaf_rejects_short_proof() -> TestResult {
    let mut bytes = leaf(7, 2).encode()?;
    bytes.truncate(bytes.len() - 32);
    assert_eq!(
        CheckpointLeaf::decode(&bytes),
        Err(JoinBundleError::LeafTruncated)
    );
    Ok(())
}

#[test]
fn checkpoint_leaf_rejects_trailing_bytes() -> TestResult {
    let mut bytes = leaf(7, 2).encode()?;
    bytes.push(0);
    assert_eq!(
        CheckpointLeaf::decode(&bytes),
        Err(JoinBundleError::LeafTrailingBytes(1))
    );
    Ok(())
}

#[test]
fn checkpoint_leaf_with_256_hashes_is_not_written() {
    let mut leaf = leaf(7, 2);
    leaf.proof.path = vec![[0; 32]; 256];
    assert_eq!(leaf.encode(), Err(JoinBundleError::LeafTooLong));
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
/// position-0 founding check.
#[test]
fn add_entry_runs_chain_entry_codec() -> TestResult {
    assert!(matches!(
        AddEntry::decode(&add_entry(0, b"item")?),
        Err(JoinBundleError::AddEntry(ChainError::FoundingEntry))
    ));
    Ok(())
}

#[test]
fn join_key_seal_wrong_length_rejected() -> TestResult {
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
    assert_eq!(bundle.metadata_snapshot(), &config.metadata_snapshot);
    Ok(())
}
