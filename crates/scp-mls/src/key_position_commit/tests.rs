//! Tests of the key-position committer and its packer
//! (`09-security-model.md` §9.7.1 "Where advances ride" and "Packing (sender
//! rule)", §9.18.17; SCP-401 AC2 "Worst case" and "Packer").
//!
//! Every test that builds a Commit checks it at two receivers: each stages it
//! through `receive_commit`, reads its advances and proposal counts through
//! `StagedGovernanceCommit`'s accessors, and runs `KeyPositions::apply_commit`
//! over them, which must derive the leaves the committer's own
//! `apply_commit` derived.
//!
//! Every group is founded by `create_group_with_context` and joined through
//! key packages from `generate_key_package_with_context_params`, so its
//! `RequiredCapabilities` is the production founding list. The groups' leaves
//! name `did:dht` identities, which key positions do not record, so every
//! `EpochTree` here is built from test identifiers by leaf index; the
//! dispatch path that fills the trees from the tree itself is SCP-406's.

use std::cell::RefCell;

use openmls::prelude::{
    Capabilities, Extension, Extensions, GroupContext, KeyPackage, LeafNodeParameters,
    MlsMessageOut, UnknownExtension,
};
use openmls_traits::OpenMlsProvider;
use scp_clock::SystemClock;
use scp_crypto::p256::testing::uncompressed_point_for;
use scp_did::Identifier;
use scp_event_log::leaf::{Actor, ContextLeafInputs, Event, ReceivedLeaf};
use scp_event_log::payload::{
    HeadPair, Heads, KeyPositionRecordedFields, KeyPositionRecordedPayload,
    MembershipChangePayload, Staging, encode_payload,
};
use scp_event_log::{EventPayload, EventType};
use scp_protocol::context::governance::GovernanceModelConfig;
use scp_protocol::context::governance::state::{GenesisGovernance, GovernanceState};
use scp_protocol::context::governance::wire::GovernanceBody;
use scp_protocol::context::key_positions::{
    CommitContents, EpochTree, EpochTreeFields, EpochTreeLeaf, KeyHistoryAdvance,
    KeyPositionCommit, KeyPositionMerge, KeyPositions, LeafChanges,
    MAX_KEY_ADVANCE_BYTES_PER_COMMIT,
};
use scp_protocol::context::leaf_owner::{LeafOwner, classify_leaf};
use scp_protocol::context::outlets::OutletRegistrationPolicy;
use scp_protocol::context::params::{CeilingPolicy, ContextMode, MemoryScope};
use scp_protocol::context::roles::{Capability, CapabilityCeiling};
use scp_protocol::context::{
    ActorContextExtension, SCP_CONTEXT_EXTENSION_TYPE_ID, ScpContextGenesis,
};
use scp_protocol::envelope::outer::BlobTtl;
use scp_protocol::node::key_events::{
    KeyEventFrame, decode_key_event_frame, encode_key_event_frame,
};
use scp_protocol::test_kel::{Identity, TestResult, incept, key};
use sha2::{Digest, Sha256};

use super::{
    KeyPositionCommitInput, KeyPositionCommitResult, KeyPositionPrefix,
    UNADVERTISED_NODE_BLOB_SIZE, commit_key_positions,
};
use crate::credential::ScpCredential;
use crate::error::MlsError;
use crate::governance_leaf_block::{GovernanceLeafBlockInput, receive_commit, seal_block};
use crate::group::{
    ScpMlsGroup, admit_and_merge_own_commit, build_own_commit, create_group_with_context,
    generate_key_package_with_context_params, join_group,
};

/// The context id, in the `"ctx-" ‖ 64 lowercase hex` form of
/// `05-contexts.md` §5.16.6, the length every context id has.
const CTX: &str = "ctx-6b6579706f736974696f6e736b6579706f736974696f6e736b6579706f7369";

/// The outer envelope's 32-byte routing id.
const ROUTING_ID: [u8; 32] = [0x52; 32];

/// The committer's test identifier, whose role is `admin`.
const COMMITTER: Identifier = Identifier::from_bytes([0xC0; 32]);

fn cred(name: &str) -> TestResult<ScpCredential> {
    Ok(ScpCredential::new(
        format!("did:dht:z6Mk{name}"),
        None,
        scp_did::SigningKeyId::Active,
    )?)
}

fn wrapping_key(name: &str) -> TestResult<[u8; 65]> {
    Ok(uncompressed_point_for(&cred(name)?.did))
}

/// The `0xFF02` extension the groups are founded on: a root context.
fn founding_extension() -> TestResult<ActorContextExtension> {
    let ceiling = ceiling();
    let positions = KeyPositions::default();
    let governance = admin_policy();
    Ok(ActorContextExtension::for_root(genesis(
        &governance,
        &ceiling,
        &positions,
    ))?)
}

/// The single-admin policy of the test contexts' creator.
fn admin_policy() -> GovernanceModelConfig {
    GovernanceModelConfig::SingleAdmin {
        admin_did: scp_did::DID::from("did:dht:z6Mkalice".to_owned()),
    }
}

/// The genesis inputs every test context shares.
fn genesis<'a>(
    governance: &'a GovernanceModelConfig,
    ceiling: &'a CapabilityCeiling,
    positions: &'a KeyPositions,
) -> ScpContextGenesis<'a> {
    ScpContextGenesis {
        context_id: CTX.to_owned(),
        creator_did: scp_did::DID::from("did:dht:z6Mkalice".to_owned()),
        creation_timestamp_secs: 1_700_000_000,
        mode: ContextMode::Encrypted,
        ttl: None,
        promotion_policy: scp_protocol::context::params::PromotionPolicy::NoPromotion,
        governance,
        ceiling_policy: CeilingPolicy::Immutable,
        ceiling,
        key_positions: positions,
    }
}

fn ceiling() -> CapabilityCeiling {
    CapabilityCeiling::new([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::MemberInvite,
        Capability::MemberRemove,
    ])
}

/// A committer and two receivers, all in one epoch.
struct Group {
    committer: ScpMlsGroup,
    receivers: Vec<ScpMlsGroup>,
    /// The number of leaves in the tree.
    size: u32,
}

/// A context group as `create_group_with_context` founds it.
fn founded() -> TestResult<ScpMlsGroup> {
    founded_on(&founding_extension()?)
}

/// A context group on `extension`, as `create_group_with_context` founds it.
fn founded_on(extension: &ActorContextExtension) -> TestResult<ScpMlsGroup> {
    Ok(create_group_with_context(
        &cred("alice")?,
        &wrapping_key("alice")?,
        extension,
        &SystemClock,
    )?)
}

/// A context group of `size` leaves as production founds it: the creator
/// adds `size − 1` members in one Commit with no `UpdatePath`, so every
/// parent node stays blank, and the first two added members join from its
/// Welcome.
fn group_of(size: u32) -> TestResult<Group> {
    group_on(size, &founding_extension()?)
}

/// [`group_of`] on `extension`.
fn group_on(size: u32, extension: &ActorContextExtension) -> TestResult<Group> {
    group_with_receivers(size, extension, 2)
}

/// [`group_of`] with the third added member on its own, for
/// [`unbounded_blob_len`].
fn group_and_measurer(size: u32) -> TestResult<(Group, Group)> {
    let mut group = group_with_receivers(size, &founding_extension()?, 3)?;
    let measurer = Group {
        committer: group.receivers.pop().ok_or("a third receiver")?,
        receivers: Vec::new(),
        size,
    };
    Ok((group, measurer))
}

/// [`group_on`] where the first `receivers` added members join.
fn group_with_receivers(
    size: u32,
    extension: &ActorContextExtension,
    receivers: u32,
) -> TestResult<Group> {
    let mut committer = founded_on(extension)?;
    let mut joiners = Vec::new();
    let mut key_packages: Vec<KeyPackage> = Vec::new();
    for index in 1..size {
        let name = format!("member{index}");
        let (bundle, signer, provider) = generate_key_package_with_context_params(
            &cred(&name)?,
            &wrapping_key(&name)?,
            &SystemClock,
        )?;
        key_packages.push(bundle.key_package().clone());
        if index <= receivers {
            joiners.push((signer, provider));
        }
    }
    let aad = seal_block(&committer, &GovernanceLeafBlockInput::empty(CTX))?;
    let failed = |e: String| MlsError::AddMemberFailed(e);
    let bundle = build_own_commit(&mut committer, aad, |g, provider, signer| {
        g.commit_builder()
            .propose_adds(key_packages)
            .load_psks(provider.storage())
            .map_err(|e| failed(e.to_string()))?
            .build(provider.rand(), provider.crypto(), signer, |_| true)
            .map_err(|e| failed(e.to_string()))?
            .stage_commit(provider)
            .map_err(|e| failed(e.to_string()))
    })?;
    let (_commit, welcome, _info) = bundle.into_messages();
    let welcome: MlsMessageOut = welcome.ok_or("the add Commit has a Welcome")?;
    admit_and_merge_own_commit(&mut committer, &SystemClock, || Ok(()))?;
    let joined = joiners.len();
    if joined != usize::try_from(receivers)? {
        return Err(format!("{joined} of {receivers} receivers in a group of {size}").into());
    }
    let receivers = joiners
        .into_iter()
        .map(|(signer, provider)| Ok(join_group(&welcome, provider, signer, &SystemClock)?))
        .collect::<TestResult<_>>()?;
    Ok(Group {
        committer,
        receivers,
        size,
    })
}

/// A test identifier for the member at `leaf_index`.
fn member(leaf_index: u32) -> Identifier {
    let mut bytes = [0x4D; 32];
    bytes[..4].copy_from_slice(&leaf_index.to_be_bytes());
    Identifier::from_bytes(bytes)
}

/// The tree of a group of `size` leaves as the key positions read it: the
/// committer at leaf 0, a test identifier at every other leaf, and the
/// context leaf at index `size`.
fn tree_of(size: u32) -> TestResult<EpochTree> {
    let mut leaves = vec![EpochTreeLeaf {
        leaf_index: 0,
        identifier: COMMITTER,
    }];
    leaves.extend((1..=size).map(|leaf_index| EpochTreeLeaf {
        leaf_index,
        identifier: member(leaf_index),
    }));
    Ok(EpochTree::new(EpochTreeFields {
        leaves: &leaves,
        context_leaf_index: size,
    })?)
}

/// The governance state in which the committer joined as `admin`, which
/// holds `member:invite`.
fn governance() -> TestResult<GovernanceState> {
    let genesis = GenesisGovernance {
        mode: ContextMode::Encrypted,
        custom_roles: Vec::new(),
        ceiling: ceiling(),
        model: GovernanceModelConfig::Majority {
            voting_window_secs: 3_600,
            min_participation_bps: 5_000,
        },
        economic_policy: None,
        pseudonym_rotation: None,
        memory_scope: MemoryScope::Ephemeral,
        ttl_deadline: None,
        outlet_policy: OutletRegistrationPolicy::try_new(Vec::new())?,
        node_list: None,
    };
    let joined = Event::context_leaf(ContextLeafInputs {
        event_type: EventType::MemberJoined,
        actor_did: Actor::Context([0x11; 32]),
        timestamp: 1_700_000_000,
        sequence: 0,
        payload: encode_payload(&MembershipChangePayload {
            subject_did: COMMITTER.to_string(),
            role_name: "admin".to_owned(),
        })?,
        prev_hash: [0; 32],
    })?;
    Ok(GovernanceState::from_leaves(genesis, [&joined])?)
}

/// The contents a key-position Commit carries: `body` and the one
/// `GroupContextExtensions` proposal.
const fn key_position_contents(body: &GovernanceBody) -> CommitContents<'_> {
    CommitContents {
        body: Some(body),
        adds: 0,
        removes: 0,
        group_context_extensions: 1,
    }
}

const fn empty_block() -> GovernanceBody {
    GovernanceBody::NoProposal {
        leaves: Vec::new(),
        reset_requests: Vec::new(),
    }
}

/// An identity whose log is an inception, a `KeyState` that installs
/// `hosts` host keys, and `rotations` `#active` rotations, each carrying the
/// hosts. `tag` makes the identifier distinct.
fn identity(tag: u8, hosts: u8, rotations: u8) -> TestResult<Identity> {
    let host_keys: Vec<(u8, u8)> = (0..hosts).map(|h| (100 + h, 150 + h)).collect();
    let installed = incept(1, 2, 240_u8.wrapping_add(tag))?.install_hosts(&host_keys)?;
    (0..rotations).try_fold(installed, |identity, seed| identity.rotate(10 + seed))
}

/// The frame of `identity`'s whole log, from sequence 0.
fn frame_bytes(identity: &Identity) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity.units().iter().map(Vec::as_slice).collect();
    Ok(encode_key_event_frame(&identity.identifier, 0, &units)?)
}

/// The decoded frames of `frames`.
fn decoded(frames: &[Vec<u8>]) -> TestResult<Vec<KeyEventFrame<'_>>> {
    Ok(frames
        .iter()
        .map(|frame| decode_key_event_frame(frame))
        .collect::<Result<_, _>>()?)
}

/// The advance bodies of `frames`.
fn bodies(frames: &[KeyEventFrame<'_>]) -> TestResult<Vec<Vec<u8>>> {
    Ok(frames
        .iter()
        .map(KeyHistoryAdvance::encode)
        .collect::<Result<_, _>>()?)
}

/// Thirteen frames whose advance bodies total exactly
/// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` bytes: twelve of an inception, four
/// hosts and thirteen rotations (sixteen events), and one of an inception,
/// nine hosts and eleven rotations.
fn thirteen_frames_at_the_byte_cap() -> TestResult<Vec<Vec<u8>>> {
    let mut frames = (0..12)
        .map(|tag| frame_bytes(&identity(tag, 4, 13)?))
        .collect::<TestResult<Vec<_>>>()?;
    frames.push(frame_bytes(&identity(12, 9, 11)?)?);
    Ok(frames)
}

/// `n` small frames, one of an inception and one host each.
fn small_frames(n: u8, first_tag: u8) -> TestResult<Vec<Vec<u8>>> {
    (0..n)
        .map(|i| frame_bytes(&identity(first_tag + i, 1, 0)?))
        .collect()
}

/// The `0xFF02` data of `extensions` replaced by `extension`'s.
fn with_extension(
    extensions: &Extensions<GroupContext>,
    extension: &ActorContextExtension,
) -> TestResult<Extensions<GroupContext>> {
    let mut replaced = extensions.clone();
    replaced.add_or_replace(Extension::Unknown(
        SCP_CONTEXT_EXTENSION_TYPE_ID,
        UnknownExtension(extension.to_canonical_bytes()?),
    ))?;
    Ok(replaced)
}

/// Which leaves a committer's prefix puts in the block.
#[derive(Clone, Copy)]
enum BlockLeaves {
    /// The `KeyPositionRecorded` leaves the prefix derives.
    Derived,
    /// One copy of Vector 80's largest leaf, signed, per advance.
    Largest,
}

/// The committer's side: its positions, governance state and tree, and the
/// derived leaves of the last prefix its callback built.
struct Committer {
    positions: KeyPositions,
    governance: GovernanceState,
    tree: EpochTree,
    extensions: Extensions<GroupContext>,
    extension: ActorContextExtension,
    sending_epoch: u64,
    last_derived: RefCell<Vec<KeyPositionRecordedPayload>>,
}

impl Committer {
    fn of(group: &Group, positions: KeyPositions) -> TestResult<Self> {
        let g = group.committer.inner()?;
        Ok(Self {
            positions,
            governance: governance()?,
            tree: tree_of(group.size)?,
            extensions: g.extensions().clone(),
            extension: group
                .committer
                .group_context_extension()?
                .ok_or("the group carries 0xFF02")?,
            sending_epoch: group.committer.epoch()?,
            last_derived: RefCell::new(Vec::new()),
        })
    }

    /// The prefix of `n` advances among `bodies`: `apply_commit` and `merge`
    /// over them, the block of `leaves`, and the extensions with the merged
    /// positions' hash.
    fn prefix(
        &self,
        bodies: &[Vec<u8>],
        n: usize,
        leaves: BlockLeaves,
    ) -> TestResult<(KeyPositionPrefix, KeyPositions)> {
        let block = empty_block();
        let advances: Vec<&[u8]> = bodies
            .get(..n)
            .ok_or("a prefix within the bodies")?
            .iter()
            .map(Vec::as_slice)
            .collect();
        let applied = self.positions.apply_commit(KeyPositionCommit {
            sending_epoch: self.sending_epoch,
            governance: &self.governance,
            tree: &self.tree,
            sender_leaf_index: 0,
            contents: key_position_contents(&block),
            advances: &advances,
        })?;
        let derived = applied.derived_leaves().to_vec();
        let recorded: Vec<Event> = derived
            .iter()
            .zip(1..)
            .map(|(payload, sequence)| recorded_leaf(payload.encode(), sequence))
            .collect::<TestResult<_>>()?;
        let owners: Vec<LeafOwner<'_>> = recorded.iter().map(classify_leaf).collect();
        let merged = applied.merge(KeyPositionMerge {
            leaves: &owners,
            created_tree: &self.tree,
            leaf_changes: LeafChanges {
                committer_leaf_index: 0,
                removed: &[],
                reseat: None,
            },
        })?;
        let block_leaves = match leaves {
            BlockLeaves::Derived => recorded.iter().map(|leaf| leaf.encode().to_vec()).collect(),
            BlockLeaves::Largest => vec![signed_largest_leaf()?; n],
        };
        let extension = ActorContextExtension {
            key_positions_hash: merged.hash(),
            ..self.extension.clone()
        };
        *self.last_derived.borrow_mut() = derived;
        Ok((
            KeyPositionPrefix {
                block_body: GovernanceBody::NoProposal {
                    leaves: block_leaves,
                    reset_requests: Vec::new(),
                }
                .encode()?,
                group_context_extensions: with_extension(&self.extensions, &extension)?,
            },
            merged.install_epoch(),
        ))
    }
}

/// One `KeyPositionRecorded` leaf with `payload`, by the committer.
fn recorded_leaf(payload: EventPayload, sequence: u64) -> TestResult<Event> {
    Ok(Event::context_leaf(ContextLeafInputs {
        event_type: EventType::KeyPositionRecorded,
        actor_did: Actor::Identity(COMMITTER),
        timestamp: 1_700_000_000,
        sequence,
        payload,
        prev_hash: [0; 32],
    })?)
}

/// Vector 80's largest leaf (`25-test-vectors.md` §25.23, "The largest
/// `KeyPositionRecorded` payload and leaf"), built from its stated inputs,
/// with its zero signature replaced by a test key's signature over the
/// leaf's canonical hash. 1,117 bytes.
fn signed_largest_leaf() -> TestResult<Vec<u8>> {
    let identifier = |role: &str| {
        Identifier::from_bytes(Sha256::digest(format!("SCP test vector identifier {role}")).into())
    };
    let pairs = |kind: &str| -> Vec<HeadPair> {
        (0..8)
            .map(|index| HeadPair {
                seq: u64::MAX,
                event_digest: Sha256::digest(format!(
                    "SCP test vector key position largest {kind} {index}"
                ))
                .into(),
            })
            .collect()
    };
    let payload = KeyPositionRecordedPayload::new(KeyPositionRecordedFields {
        identifier: identifier("key position largest"),
        heads: Heads::Contested {
            heads: pairs("head"),
            since: u64::MAX,
        },
        presented: pairs("tip"),
        staging: Some(Staging {
            since: u64::MAX,
            by: identifier("key position largest stager"),
        }),
    })?
    .encode()
    .data;
    // The nine-element leaf of spec 07 §7.3.1.1 "The leaf bound", each field
    // in its widest form.
    let mut leaf = vec![0x99, 0xb3];
    leaf.extend_from_slice(b"KeyPositionRecorded");
    leaf.extend_from_slice(&[0xd9, 0x38]);
    leaf.extend_from_slice(
        identifier("key position largest committer")
            .to_string()
            .as_bytes(),
    );
    for _ in 0..2 {
        leaf.push(0xcf);
        leaf.extend_from_slice(&u64::MAX.to_be_bytes());
    }
    leaf.extend_from_slice(&[0x91, 0xc5]);
    leaf.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
    leaf.extend_from_slice(&payload);
    leaf.extend_from_slice(&[0xdc, 0x00, 0x20]);
    leaf.extend_from_slice(&[0xcc, 0xff].repeat(32));
    leaf.extend_from_slice(&[0xc4, 0x40]);
    let signature_at = leaf.len();
    leaf.extend_from_slice(&[0; 64]);
    leaf.push(0xa7);
    leaf.extend_from_slice(b"#active");
    leaf.extend_from_slice(&[0xc4, 0x20]);
    leaf.extend_from_slice(&[0; 32]);
    assert_eq!(
        hex::encode(Sha256::digest(&leaf)),
        "fc87bb69cb1287130282a5629691fe0a848f0dddc8cfaa930bad8acdcd31534f",
        "Vector 80's largest leaf"
    );
    let digest = ReceivedLeaf::decode(&leaf)?.canonical_hash();
    let signature = scp_crypto::p256::sign_prehash_rfc6979(&key(0x77), &digest)?;
    leaf.get_mut(signature_at..signature_at + 64)
        .ok_or("the signature field")?
        .copy_from_slice(&signature);
    assert_eq!(ReceivedLeaf::decode(&leaf)?.canonical_hash(), digest);
    assert_eq!(leaf.len(), 1_117);
    Ok(leaf)
}

/// The input for `frames` published to nodes of `node_blob_sizes`.
fn input<'a>(
    frames: &'a [KeyEventFrame<'a>],
    node_blob_sizes: &'a [Option<u64>],
) -> KeyPositionCommitInput<'a> {
    KeyPositionCommitInput {
        advances: frames,
        node_blob_sizes,
        routing_id: &ROUTING_ID,
        recipient_hint: None,
        blob_ttl: BlobTtl::commit(),
        replace_own_leaf: None,
    }
}

/// The committer commits `frames` to nodes of `node_blob_sizes` from
/// `positions`, with `leaves` in its block; returns the result and the
/// positions after the carried prefix, with the leaves its `apply_commit`
/// derived.
fn commit(
    group: &mut Group,
    positions: &KeyPositions,
    frames: &[KeyEventFrame<'_>],
    node_blob_sizes: &[Option<u64>],
    leaves: BlockLeaves,
) -> TestResult<Committed> {
    commit_input(group, positions, input(frames, node_blob_sizes), leaves)
}

/// [`commit`] with the whole input given.
fn commit_input(
    group: &mut Group,
    positions: &KeyPositions,
    input: KeyPositionCommitInput<'_>,
    leaves: BlockLeaves,
) -> TestResult<Committed> {
    let committer = Committer::of(group, positions.clone())?;
    let bodies = bodies(input.advances)?;
    let merged = RefCell::new(None);
    let result = commit_key_positions(
        &mut group.committer,
        CTX,
        input,
        &mut |n| {
            let (prefix, positions) = committer
                .prefix(&bodies, n, leaves)
                .map_err(|e| MlsError::CommitProcessingFailed(e.to_string()))?;
            *merged.borrow_mut() = Some(positions);
            Ok(prefix)
        },
        &SystemClock,
    )?;
    Ok(Committed {
        positions: merged.into_inner().ok_or("the prefix ran")?,
        derived: committer.last_derived.into_inner(),
        sending_epoch: committer.sending_epoch,
        carried_bodies: bodies
            .get(..result.carried)
            .ok_or("carried within the input")?
            .to_vec(),
        result,
    })
}

struct Committed {
    result: KeyPositionCommitResult,
    /// The committer's positions after the carried prefix merged.
    positions: KeyPositions,
    derived: Vec<KeyPositionRecordedPayload>,
    sending_epoch: u64,
    carried_bodies: Vec<Vec<u8>>,
}

/// Both receivers stage the Commit, read the carried advances in order,
/// and derive through `apply_commit` the leaves the committer derived; then
/// they merge it. `positions` is the receivers' state before the Commit.
fn receive_at_both(
    group: &mut Group,
    committed: &Committed,
    positions: &KeyPositions,
) -> TestResult {
    let governance = governance()?;
    let tree = tree_of(group.size)?;
    let expected: Vec<&[u8]> = committed.carried_bodies.iter().map(Vec::as_slice).collect();
    for receiver in &mut group.receivers {
        let staged = receive_commit(receiver, CTX, &committed.result.commit_bytes)?;
        assert_eq!(staged.sending_epoch(), committed.sending_epoch);
        let advances = staged.key_history_advances();
        assert_eq!(advances, expected, "the advances, in proposal order");
        let body = GovernanceBody::decode(staged.body())?;
        let contents = staged.commit_contents(Some(&body));
        assert_eq!(
            (
                contents.adds,
                contents.removes,
                contents.group_context_extensions
            ),
            (0, 0, 1)
        );
        let applied = positions.apply_commit(KeyPositionCommit {
            sending_epoch: staged.sending_epoch(),
            governance: &governance,
            tree: &tree,
            sender_leaf_index: staged.sender_leaf_index().u32(),
            contents,
            advances: &advances,
        })?;
        assert_eq!(
            applied.derived_leaves(),
            committed.derived.as_slice(),
            "the receiver's verdict is the committer's"
        );
        staged.merge(receiver)?;
    }
    Ok(())
}

/// The HPKE ciphertexts the committer's `UpdatePath` carries in `group`'s
/// current tree, by RFC 9420 §4.1.2 and §7.6: one per node in the
/// resolution of each copath node. When every parent node is blank, a
/// copath node's resolution is every non-blank leaf beneath it, so the path
/// carries one ciphertext per leaf other than the committer's. The function
/// refuses any other tree rather than count one.
fn path_ciphertexts(group: &ScpMlsGroup) -> TestResult<usize> {
    let tree = group.inner()?.export_ratchet_tree();
    if tree.parents().next().is_some() {
        return Err("a non-blank parent node; this count reads only all-blank parents".into());
    }
    Ok(tree.leaves().count() - 1)
}

/// AC2 "Worst case": thirteen advances totalling exactly 131,072 body
/// bytes and thirteen eight-head 1,117-byte `KeyPositionRecorded` leaves fit
/// one 262,144-byte blob from a 96-leaf tree whose `UpdatePath` carries the
/// most ciphertexts RFC 9420 §4.1.2 allows.
///
/// What else a real Commit carries, each at its widest: the committer's
/// replacement leaf carries the `0xFF03` attestation besides `0xFF01`; the
/// context is a child of two parents, every context id in the 68-character
/// form of `05-contexts.md` §5.16.6; and the outer envelope carries a 32-byte
/// recipient hint. Spec 05 states no largest parent count, so two parents
/// stand for the bridge case and the packer's measurement covers the rest.
///
/// Tree layout. The creator added the 95 other members in one Commit with no
/// `UpdatePath`, so every parent node is blank and no leaf is unmerged
/// under a non-blank node. The committer's `UpdatePath` encrypts its path secret to
/// the resolution of each copath node; a blank node's resolution is the
/// union of its children's, so each copath subtree resolves to its leaves,
/// and the path carries one ciphertext per other leaf: 95. No layout carries
/// more: a non-blank copath node would stand for every leaf beneath it.
#[test]
fn worst_case_key_position_commit_fits_the_blob() -> TestResult {
    let ceiling = ceiling();
    let no_positions = KeyPositions::default();
    let governance = admin_policy();
    let child = ActorContextExtension::for_child(
        genesis(&governance, &ceiling, &no_positions),
        vec![
            format!("ctx-{}", "70".repeat(32)),
            format!("ctx-{}", "71".repeat(32)),
        ],
        [0x72; 32],
    )?;
    assert_eq!(child.parent_context_ids.len(), 2);
    let mut group = group_on(96, &child)?;
    let frames = thirteen_frames_at_the_byte_cap()?;
    let frames = decoded(&frames)?;
    let total: usize = bodies(&frames)?.iter().map(Vec::len).sum();
    assert_eq!(total, MAX_KEY_ADVANCE_BYTES_PER_COMMIT);
    assert_eq!(path_ciphertexts(&group.committer)?, 95);
    let positions = KeyPositions::default();
    let attestation = attestation_extension()?;
    let leaf = LeafNodeParameters::builder()
        .with_capabilities(crate::capabilities::scp_leaf_capabilities())
        .with_extensions(Extensions::from_vec(vec![
            crate::wrapping_extension::make_wrapping_key_extension(&wrapping_key("alice")?),
            attestation,
        ])?)
        .build();
    let hint = [0x48; 32];
    let committed = commit_input(
        &mut group,
        &positions,
        KeyPositionCommitInput {
            recipient_hint: Some(&hint),
            replace_own_leaf: Some(leaf),
            ..input(&frames, &[None])
        },
        BlockLeaves::Largest,
    )?;
    assert_eq!(committed.result.carried, 13);
    assert_eq!(committed.result.budget, 262_144);
    assert!(committed.result.blob_len <= 262_144);
    println!(
        "worst-case key-position blob: {} bytes, margin {} bytes",
        committed.result.blob_len,
        262_144 - committed.result.blob_len
    );
    receive_at_both(&mut group, &committed, &positions)
}

/// The committer's `0xFF03` attestation (`09-security-model.md` §9.5.2) at
/// its real size: the committer's DID, the four leaf keys, `#active`, two
/// timestamps and a 64-byte signature. The receivers read no attestation
/// on an `UpdatePath` leaf, so the signature is not one.
fn attestation_extension() -> TestResult<Extension> {
    let hpke = |byte: u8| -> TestResult<_> {
        Ok(*scp_crypto::mlkem1024p384::derive_key_pair(&[byte; 32])?
            .public_key()
            .as_bytes())
    };
    let attestation = crate::keypackage_attestation::KeyPackageAttestation {
        did: cred("alice")?.did,
        leaf_signature_key: *crate::leaf_key::LeafSigner::from_seed(&zeroize::Zeroizing::new(
            [0x31; 32],
        ))?
        .public(),
        leaf_encryption_key: hpke(0x32)?,
        init_key: hpke(0x33)?,
        wrapping_key: wrapping_key("alice")?,
        signing_key_id: scp_did::SigningKeyId::Active,
        issued_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        signature: [0x5a; 64],
    };
    Ok(attestation.make_attestation_extension())
}

/// A first advance whose body is `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` + 1
/// bytes.
fn oversized_frame() -> TestResult<Vec<u8>> {
    let mut identity = incept(1, 2, 3)?;
    let mut installed = 0u8;
    for total in [151_u8, 161, 162, 163, 164, 165, 166, 167] {
        let hosts: Vec<(u8, u8)> = (installed..total)
            .map(|h| (h, h.wrapping_add(128)))
            .collect();
        identity = identity.install_hosts(&hosts)?;
        installed = total;
    }
    frame_bytes(&identity.rotate(10)?.rotate(11)?)
}

#[test]
fn unadvertised_node_blob_size_is_the_protocol_max_blob_size() {
    assert_eq!(
        u64::try_from(scp_protocol::envelope::did_record::MAX_BLOB_SIZE).ok(),
        Some(UNADVERTISED_NODE_BLOB_SIZE)
    );
}

/// AC2 "Packer": a node that advertises 131,072 bytes takes fewer than the
/// thirteen advances W carries, in a blob within its size.
#[test]
fn a_smaller_node_blob_size_carries_fewer_advances() -> TestResult {
    let (mut group, measurer) = group_and_measurer(96)?;
    let frames = thirteen_frames_at_the_byte_cap()?;
    let frames = decoded(&frames)?;
    let positions = KeyPositions::default();
    let committed = commit(
        &mut group,
        &positions,
        &frames,
        &[Some(131_072)],
        BlockLeaves::Largest,
    )?;
    assert!(
        committed.result.carried < 13,
        "{}",
        committed.result.carried
    );
    assert!(committed.result.carried >= 1);
    assert_eq!(committed.result.budget, 131_072);
    assert!(committed.result.blob_len <= 131_072);
    assert_eq!(committed.result.blob.len(), committed.result.blob_len);
    receive_at_both(&mut group, &committed, &positions)?;
    let one_more = frames
        .get(..=committed.result.carried)
        .ok_or("one more advance")?;
    assert!(
        unbounded_blob_len(measurer, one_more, BlockLeaves::Largest)? > 131_072,
        "one more advance than the packer carried would have fit"
    );
    Ok(())
}

/// The framed length of the Commit carrying all of `frames` by the committer
/// of a fresh group, measured with no budget to stop the packer. Every fresh
/// group of one size has the same all-blank layout, whichever member commits,
/// and padding fixes the Commit's length, so the length is the one the tested
/// group would give.
fn unbounded_blob_len(
    mut group: Group,
    frames: &[KeyEventFrame<'_>],
    leaves: BlockLeaves,
) -> TestResult<usize> {
    let committed = commit(
        &mut group,
        &KeyPositions::default(),
        frames,
        &[Some(u64::MAX)],
        leaves,
    )?;
    assert_eq!(committed.result.carried, frames.len());
    Ok(committed.result.blob_len)
}

/// The tree that P2 grows past W's: W's blob left a margin of about 81,700
/// bytes, and each further leaf adds one HPKE ciphertext (a 65-byte KEM
/// output and a 48-byte sealed path secret, with their length prefixes, 115
/// bytes) to the committer's `UpdatePath`, so about 711 more leaves pass
/// 262,144. 840 leaves leave slack for the 4,096-byte Commit padding. Spec
/// 05's member cap is not `scp-mls`'s to enforce; the test passes it to
/// reach the bound.
const P2_TREE_SIZE: u32 = 840;

/// AC2 "Packer": in a tree large enough that thirteen advances no longer fit
/// 262,144 bytes, the Commit carries fewer, and a second Commit carries the
/// rest.
#[test]
fn advances_that_do_not_fit_wait_for_the_next_commit() -> TestResult {
    let (mut group, measurer) = group_and_measurer(P2_TREE_SIZE)?;
    assert_eq!(
        path_ciphertexts(&group.committer)?,
        usize::try_from(P2_TREE_SIZE)? - 1
    );
    let frames = thirteen_frames_at_the_byte_cap()?;
    let frames = decoded(&frames)?;
    let before = KeyPositions::default();
    let first = commit(&mut group, &before, &frames, &[None], BlockLeaves::Derived)?;
    assert!(first.result.carried < 13, "{}", first.result.carried);
    assert!(first.result.blob_len <= 262_144);
    receive_at_both(&mut group, &first, &before)?;
    let one_more = frames
        .get(..=first.result.carried)
        .ok_or("one more advance")?;
    assert!(
        unbounded_blob_len(measurer, one_more, BlockLeaves::Derived)? > 262_144,
        "one more advance than the first Commit carried would have fit"
    );

    let rest = frames.get(first.result.carried..).ok_or("the rest")?;
    let second = commit(
        &mut group,
        &first.positions,
        rest,
        &[None],
        BlockLeaves::Derived,
    )?;
    assert_eq!(second.result.carried, rest.len());
    assert!(second.result.blob_len <= 262_144);
    receive_at_both(&mut group, &second, &first.positions)
}

/// AC2 "Packer": a node that advertises none counts as 262,144 bytes, so on
/// an input that 262,144 bytes carry in full and 131,072 bytes do not, the
/// unadvertised node carries more.
#[test]
fn an_unadvertised_node_counts_as_the_max_blob_size() -> TestResult {
    let frames = thirteen_frames_at_the_byte_cap()?;
    let frames = decoded(&frames)?;
    let positions = KeyPositions::default();

    let mut group = group_of(3)?;
    let unadvertised = commit(
        &mut group,
        &positions,
        &frames,
        &[None],
        BlockLeaves::Derived,
    )?;
    assert_eq!(unadvertised.result.budget, UNADVERTISED_NODE_BLOB_SIZE);
    assert_eq!(unadvertised.result.carried, 13);
    assert!(unadvertised.result.blob_len > 131_072);
    receive_at_both(&mut group, &unadvertised, &positions)?;

    let mut group = group_of(3)?;
    let small = commit(
        &mut group,
        &positions,
        &frames,
        &[Some(131_072)],
        BlockLeaves::Derived,
    )?;
    assert!(small.result.carried < unadvertised.result.carried);
    receive_at_both(&mut group, &small, &positions)
}

/// The group is in `epoch` with no pending Commit: a refusal left nothing
/// behind.
fn assert_untouched(group: &ScpMlsGroup, epoch: u64) -> TestResult {
    assert_eq!(group.epoch()?, epoch);
    assert!(group.inner()?.pending_commit().is_none());
    Ok(())
}

/// Commits `frames` to nodes of `node_blob_sizes` with `replace_own_leaf`,
/// with a prefix of no leaves and the group's own extensions, expecting a
/// refusal; returns it after checking the group is untouched.
fn refusal(
    group: &mut Group,
    frames: &[KeyEventFrame<'_>],
    node_blob_sizes: &[Option<u64>],
    replace_own_leaf: Option<LeafNodeParameters>,
    routing_id: &[u8],
) -> TestResult<MlsError> {
    let epoch = group.committer.epoch()?;
    let extensions = group.committer.inner()?.extensions().clone();
    let result = commit_key_positions(
        &mut group.committer,
        CTX,
        KeyPositionCommitInput {
            routing_id,
            replace_own_leaf,
            ..input(frames, node_blob_sizes)
        },
        &mut |_| {
            Ok(KeyPositionPrefix {
                block_body: Vec::new(),
                group_context_extensions: extensions.clone(),
            })
        },
        &SystemClock,
    );
    assert_untouched(&group.committer, epoch)?;
    match result {
        Ok(committed) => Err(format!("expected a refusal, carried {}", committed.carried).into()),
        Err(error) => Ok(error),
    }
}

/// AC2 "Packer" and the refusals: two nodes give the smaller budget; no
/// node, no advance, an advance body one byte over 131,072, a repeated
/// advance, a replacement leaf without SCP's capabilities, a first advance
/// over the budget and an envelope that cannot be built are each refused
/// before anything merges.
#[test]
fn the_packer_reads_the_smallest_node_and_refuses_what_cannot_be_sent() -> TestResult {
    let frames = thirteen_frames_at_the_byte_cap()?;
    let frames = decoded(&frames)?;
    let positions = KeyPositions::default();
    let mut group = group_of(3)?;
    let two_nodes = commit(
        &mut group,
        &positions,
        &frames[..1],
        &[Some(200_000), None],
        BlockLeaves::Derived,
    )?;
    assert_eq!(two_nodes.result.budget, 200_000);
    assert_eq!(two_nodes.result.carried, 1);
    receive_at_both(&mut group, &two_nodes, &positions)?;

    assert!(matches!(
        refusal(&mut group, &frames, &[], None, &ROUTING_ID)?,
        MlsError::NoPublishNode
    ));
    assert!(matches!(
        refusal(&mut group, &[], &[None], None, &ROUTING_ID)?,
        MlsError::NoKeyAdvance
    ));

    let oversized = oversized_frame()?;
    let oversized = decode_key_event_frame(&oversized)?;
    assert!(matches!(
        refusal(&mut group, &[oversized], &[None], None, &ROUTING_ID)?,
        MlsError::KeyAdvanceBody(too_large) if too_large.len == MAX_KEY_ADVANCE_BYTES_PER_COMMIT + 1
    ));

    let repeated = [frames[0].clone(), frames[1].clone(), frames[0].clone()];
    assert!(matches!(
        refusal(&mut group, &repeated, &[None], None, &ROUTING_ID)?,
        MlsError::RepeatedKeyAdvance { index: 2 }
    ));

    let without_advance_type = LeafNodeParameters::builder()
        .with_capabilities(Capabilities::new(
            None,
            Some(&[crate::group::SCP_CIPHERSUITE]),
            None,
            None,
            None,
        ))
        .build();
    assert!(matches!(
        refusal(
            &mut group,
            &frames[..1],
            &[None],
            Some(without_advance_type),
            &ROUTING_ID
        )?,
        MlsError::ReplacedLeafCapabilities
    ));

    assert!(matches!(
        refusal(&mut group, &frames[..1], &[Some(40_000)], None, &ROUTING_ID)?,
        MlsError::KeyAdvanceDoesNotFit { budget: 40_000, blob_len } if blob_len > 40_000
    ));

    assert!(matches!(
        refusal(&mut group, &frames[..1], &[None], None, &[0x52; 31])?,
        MlsError::KeyPositionCommitFrame(_)
    ));
    Ok(())
}

/// A replacement leaf that keeps SCP's capabilities is committed, and the
/// receivers accept the Commit.
#[test]
fn a_replacement_leaf_with_the_scp_capabilities_is_committed() -> TestResult {
    let frames = small_frames(1, 30)?;
    let frames = decoded(&frames)?;
    let positions = KeyPositions::default();
    let mut group = group_of(3)?;
    let committer = Committer::of(&group, positions.clone())?;
    let bodies = bodies(&frames)?;
    let leaf = LeafNodeParameters::builder()
        .with_capabilities(crate::capabilities::scp_leaf_capabilities())
        .with_extensions(Extensions::single(
            crate::wrapping_extension::make_wrapping_key_extension(&wrapping_key("alice")?),
        )?)
        .build();
    let result = commit_key_positions(
        &mut group.committer,
        CTX,
        KeyPositionCommitInput {
            replace_own_leaf: Some(leaf),
            ..input(&frames, &[None])
        },
        &mut |n| {
            committer
                .prefix(&bodies, n, BlockLeaves::Derived)
                .map(|(prefix, _)| prefix)
                .map_err(|e| MlsError::CommitProcessingFailed(e.to_string()))
        },
        &SystemClock,
    )?;
    let outcome = Committed {
        positions: KeyPositions::default(),
        derived: committer.last_derived.into_inner(),
        sending_epoch: committer.sending_epoch,
        carried_bodies: bodies,
        result,
    };
    receive_at_both(&mut group, &outcome, &positions)
}

/// On a group `create_group_with_context` founds, joined through key packages
/// from `generate_key_package_with_context_params`, a key-position Commit is
/// accepted at both receivers: every leaf declares proposal type `0xF000`
/// (no `UnsupportedProposalType`), and the founded `RequiredCapabilities`
/// lists `0xFF02` (no `ExtensionNotInRequiredCapabilities`).
#[test]
fn a_key_position_commit_is_accepted_by_openmls() -> TestResult {
    let frames = small_frames(1, 40)?;
    let frames = decoded(&frames)?;
    let positions = KeyPositions::default();
    let mut group = group_of(3)?;
    let committed = commit(
        &mut group,
        &positions,
        &frames,
        &[None],
        BlockLeaves::Derived,
    )?;
    assert_eq!(committed.result.carried, 1);
    receive_at_both(&mut group, &committed, &positions)
}

/// The advances the receivers read feed `apply_commit` and give the verdict
/// the committer's own `apply_commit` gave: the same derived leaves.
#[test]
fn receivers_derive_the_committers_leaves() -> TestResult {
    let frames = small_frames(3, 50)?;
    let frames = decoded(&frames)?;
    let positions = KeyPositions::default();
    let mut group = group_of(3)?;
    let committed = commit(
        &mut group,
        &positions,
        &frames,
        &[None],
        BlockLeaves::Derived,
    )?;
    assert_eq!(committed.result.carried, 3);
    assert_eq!(committed.derived.len(), 3);
    receive_at_both(&mut group, &committed, &positions)
}

/// A group `create_group_with_context` founds lists exactly `0xFF01` and
/// `0xFF02` as extension types and `0xF000` as a proposal type in its
/// `RequiredCapabilities` (`05-contexts.md` §5.13.3, "The type names the rule
/// set").
#[test]
fn a_founded_group_requires_exactly_the_scp_types() -> TestResult {
    use openmls::prelude::{ExtensionType, ProposalType};
    let group = founded()?;
    let inner = group.inner()?;
    let required = inner
        .extensions()
        .required_capabilities()
        .ok_or("the founded group carries RequiredCapabilities")?;
    assert_eq!(
        required.extension_types(),
        [
            ExtensionType::Unknown(crate::wrapping_extension::SCP_WRAPPING_KEY_EXTENSION_TYPE),
            ExtensionType::Unknown(SCP_CONTEXT_EXTENSION_TYPE_ID),
        ]
    );
    assert_eq!(
        required.proposal_types(),
        [ProposalType::Custom(
            scp_protocol::context::key_positions::KEY_HISTORY_ADVANCE_PROPOSAL_TYPE
        )]
    );
    assert!(required.credential_types().is_empty());
    Ok(())
}

/// An Add of a key package whose leaf declares `0xFF01` and `0xFF02` but not
/// proposal type `0xF000` is refused on a founded group, so no member can
/// join that would refuse the group's key-position Commits. The same
/// key package declaring `0xF000` is accepted, so the refusal is the missing
/// proposal type's.
#[test]
fn an_add_whose_leaf_lacks_0xf000_is_refused_on_a_founded_group() -> TestResult {
    let mut group = founded()?;
    let epoch = group.epoch()?;
    let refused = crate::group::add_member(
        &mut group,
        key_package_declaring(None)?,
        &GovernanceLeafBlockInput::empty(CTX),
        &SystemClock,
    )
    .err()
    .ok_or("an Add lacking 0xF000 was accepted")?;
    println!("an Add lacking 0xF000: {refused:?}");
    assert!(
        matches!(&refused, MlsError::AddMemberFailed(_)),
        "{refused:?}"
    );
    assert_untouched(&group, epoch)?;

    let advance = [openmls::prelude::ProposalType::Custom(
        scp_protocol::context::key_positions::KEY_HISTORY_ADVANCE_PROPOSAL_TYPE,
    )];
    crate::group::add_member(
        &mut group,
        key_package_declaring(Some(&advance))?,
        &GovernanceLeafBlockInput::empty(CTX),
        &SystemClock,
    )?;
    Ok(())
}

/// A key package for "bob" built through openmls's own builder, whose leaf
/// declares `0xFF01`, `0xFF02` and `proposals`, and carries a wrapping key.
fn key_package_declaring(
    proposals: Option<&[openmls::prelude::ProposalType]>,
) -> TestResult<openmls::prelude::KeyPackageIn> {
    use openmls::prelude::{BasicCredential, CredentialType, CredentialWithKey, ExtensionType};
    let provider = crate::InMemoryMlsProvider::default();
    let signer =
        crate::leaf_key::LeafSigner::new(crate::group::SCP_CIPHERSUITE.signature_algorithm())?;
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[crate::group::SCP_CIPHERSUITE]),
            Some(&[
                ExtensionType::Unknown(crate::wrapping_extension::SCP_WRAPPING_KEY_EXTENSION_TYPE),
                ExtensionType::Unknown(SCP_CONTEXT_EXTENSION_TYPE_ID),
            ]),
            proposals,
            Some(&[CredentialType::Basic]),
        ))
        .leaf_node_extensions(Extensions::single(
            crate::wrapping_extension::make_wrapping_key_extension(&wrapping_key("bob")?),
        )?)
        .key_package_lifetime(crate::lifetime::key_package_lifetime(&SystemClock))
        .build(
            crate::group::SCP_CIPHERSUITE,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(cred("bob")?.to_bytes()?).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )?;
    Ok(bundle.key_package().clone().into())
}

/// Each receiver applies a key-position Commit's advances to its own
/// positions, merges the leaves the Commit's block carries, and reaches the
/// `key_positions_hash` the Commit's extension commits (`05-contexts.md`
/// §5.13.3 rule 11, "Key positions"). Two Commits run in turn, so the
/// second starts from the positions the first merged.
#[test]
fn a_receivers_merged_positions_hash_to_the_commits_key_positions_hash() -> TestResult {
    let mut group = group_of(3)?;
    let first_frames = small_frames(1, 80)?;
    let first_frames = decoded(&first_frames)?;
    let first = commit(
        &mut group,
        &KeyPositions::default(),
        &first_frames,
        &[None],
        BlockLeaves::Derived,
    )?;
    let after_first = receive_and_merge(&mut group, &first, &KeyPositions::default())?;
    assert_ne!(after_first.hash(), KeyPositions::default().hash());

    let second_frames = small_frames(1, 81)?;
    let second_frames = decoded(&second_frames)?;
    let second = commit(
        &mut group,
        &first.positions,
        &second_frames,
        &[None],
        BlockLeaves::Derived,
    )?;
    let after_second = receive_and_merge(&mut group, &second, &after_first)?;
    assert_ne!(after_second.hash(), after_first.hash());
    Ok(())
}

/// Both receivers stage a Commit whose block carries the derived leaves,
/// apply its advances to `positions`, verify each received leaf against the
/// leaf they derive, merge, and check that the merged positions' hash is the
/// `key_positions_hash` the merged group context carries. Returns the merged
/// positions, which both receivers reach.
fn receive_and_merge(
    group: &mut Group,
    committed: &Committed,
    positions: &KeyPositions,
) -> TestResult<KeyPositions> {
    let governance = governance()?;
    let tree = tree_of(group.size)?;
    let mut reached = Vec::new();
    for receiver in &mut group.receivers {
        let staged = receive_commit(receiver, CTX, &committed.result.commit_bytes)?;
        let advances = staged.key_history_advances();
        let body = GovernanceBody::decode(staged.body())?;
        let applied = positions.apply_commit(KeyPositionCommit {
            sending_epoch: staged.sending_epoch(),
            governance: &governance,
            tree: &tree,
            sender_leaf_index: staged.sender_leaf_index().u32(),
            contents: staged.commit_contents(Some(&body)),
            advances: &advances,
        })?;
        let GovernanceBody::NoProposal { leaves, .. } = &body else {
            return Err("a key-position block carries no proposal".into());
        };
        assert_eq!(leaves.len(), applied.derived_leaves().len());
        let events: Vec<Event> = leaves
            .iter()
            .zip(applied.derived_leaves())
            .zip(1..)
            .map(|((bytes, payload), sequence)| {
                Ok(
                    ReceivedLeaf::decode(bytes)?.verify_context_leaf(&ContextLeafInputs {
                        event_type: EventType::KeyPositionRecorded,
                        actor_did: Actor::Identity(COMMITTER),
                        timestamp: 1_700_000_000,
                        sequence,
                        payload: payload.encode(),
                        prev_hash: [0; 32],
                    })?,
                )
            })
            .collect::<TestResult<_>>()?;
        let owners: Vec<LeafOwner<'_>> = events.iter().map(classify_leaf).collect();
        let merged = applied.merge(KeyPositionMerge {
            leaves: &owners,
            created_tree: &tree,
            leaf_changes: LeafChanges {
                committer_leaf_index: staged.sender_leaf_index().u32(),
                removed: &[],
                reseat: None,
            },
        })?;
        staged.merge(receiver)?;
        let committed_hash = receiver
            .group_context_extension()?
            .ok_or("the merged group carries 0xFF02")?
            .key_positions_hash;
        assert_eq!(
            merged.hash(),
            committed_hash,
            "the receiver's merged positions are the ones the Commit committed"
        );
        reached.push(merged.install_epoch());
    }
    let [a, b]: [KeyPositions; 2] = reached.try_into().map_err(|_| "two receivers")?;
    assert_eq!(a.hash(), b.hash());
    Ok(a)
}

/// A Commit whose framed length is exactly the budget is carried: the fit
/// check admits a blob equal to the smallest node's `max_blob_size`, which a
/// node accepts (§9.7.1 "Packing (sender rule)").
#[test]
fn a_blob_exactly_at_the_budget_is_carried() -> TestResult {
    let frames = small_frames(2, 90)?;
    let frames = decoded(&frames)?;
    let measured = unbounded_blob_len(group_of(3)?, &frames, BlockLeaves::Derived)?;
    let mut group = group_of(3)?;
    let positions = KeyPositions::default();
    let at_budget = commit(
        &mut group,
        &positions,
        &frames,
        &[Some(u64::try_from(measured)?)],
        BlockLeaves::Derived,
    )?;
    assert_eq!(at_budget.result.carried, 2);
    assert_eq!(at_budget.result.blob_len, measured);
    receive_at_both(&mut group, &at_budget, &positions)
}

/// A key-position Commit asked of a group that already holds a pending
/// Commit is refused before any build, and the pending Commit stays.
#[test]
fn a_group_with_a_pending_commit_refuses_and_keeps_it() -> TestResult {
    let frames = small_frames(1, 95)?;
    let frames = decoded(&frames)?;
    let mut group = group_of(3)?;
    let aad = seal_block(&group.committer, &GovernanceLeafBlockInput::empty(CTX))?;
    build_own_commit(&mut group.committer, aad, |g, provider, signer| {
        g.commit_builder()
            .force_self_update(true)
            .load_psks(provider.storage())
            .map_err(|e| MlsError::CommitProcessingFailed(e.to_string()))?
            .build(provider.rand(), provider.crypto(), signer, |_| true)
            .map_err(|e| MlsError::CommitProcessingFailed(e.to_string()))?
            .stage_commit(provider)
            .map_err(|e| MlsError::CommitProcessingFailed(e.to_string()))
    })?;
    assert!(group.committer.inner()?.pending_commit().is_some());
    let extensions = group.committer.inner()?.extensions().clone();
    let refused = commit_key_positions(
        &mut group.committer,
        CTX,
        input(&frames, &[None]),
        &mut |_| {
            Ok(KeyPositionPrefix {
                block_body: Vec::new(),
                group_context_extensions: extensions.clone(),
            })
        },
        &SystemClock,
    );
    assert!(
        matches!(refused, Err(MlsError::CommitAlreadyPending)),
        "{refused:?}"
    );
    assert!(group.committer.inner()?.pending_commit().is_some());
    Ok(())
}

/// The first prefix stays within `MAX_KEY_ADVANCES_PER_COMMIT` advances and
/// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` body bytes even where the blob has
/// room: fourteen small advances carry thirteen, and ten advances of 13,160
/// bytes, 131,600 in all, carry nine.
#[test]
fn the_first_prefix_stays_within_thirteen_advances_and_131072_bytes() -> TestResult {
    let positions = KeyPositions::default();

    let small = small_frames(14, 70)?;
    let small = decoded(&small)?;
    let mut group = group_of(3)?;
    let by_count = commit(
        &mut group,
        &positions,
        &small,
        &[None],
        BlockLeaves::Derived,
    )?;
    assert_eq!(by_count.result.carried, 13);
    receive_at_both(&mut group, &by_count, &positions)?;

    let large = (0..10)
        .map(|tag| frame_bytes(&identity(100 + tag, 9, 11)?))
        .collect::<TestResult<Vec<_>>>()?;
    let large = decoded(&large)?;
    let lengths: Vec<usize> = bodies(&large)?.iter().map(Vec::len).collect();
    assert_eq!(lengths, vec![13_160; 10]);
    let mut group = group_of(3)?;
    let by_bytes = commit(
        &mut group,
        &positions,
        &large,
        &[None],
        BlockLeaves::Derived,
    )?;
    assert_eq!(by_bytes.result.carried, 9);
    assert!(
        by_bytes.result.blob_len + 13_160 < 262_144,
        "the blob had room for a tenth"
    );
    receive_at_both(&mut group, &by_bytes, &positions)
}

/// The TTL, in seconds, the TTL-bearing test context commits.
const FOUNDED_TTL_SECS: u64 = 3_600;

/// A root `0xFF02` extension committing a `ttl` of [`FOUNDED_TTL_SECS`] and
/// `promotion_policy` 1.
fn ttl_founding_extension() -> TestResult<ActorContextExtension> {
    let ceiling = ceiling();
    let positions = KeyPositions::default();
    let governance = admin_policy();
    Ok(ActorContextExtension::for_root(ScpContextGenesis {
        ttl: Some(std::time::Duration::from_secs(FOUNDED_TTL_SECS)),
        promotion_policy: scp_protocol::context::params::PromotionPolicy::Promotable,
        ..genesis(&governance, &ceiling, &positions)
    })?)
}

/// Spec 05 §5.13.3 "TTL and promotion policy" and rule 11: a key-position
/// Commit, built, admitted and merged through `commit_key_positions`, whose
/// `GroupContextExtensions` proposal moves `key_positions_hash`, leaves
/// `ttl_secs` at 3,600 and `promotion_policy` at 1 at the committer and at
/// both receivers.
#[test]
fn a_key_position_commit_keeps_ttl_secs_and_promotion_policy() -> TestResult {
    let founded = ttl_founding_extension()?;
    let frames = small_frames(1, 90)?;
    let frames = decoded(&frames)?;
    let positions = KeyPositions::default();
    let mut group = group_on(3, &founded)?;
    let committed = commit(
        &mut group,
        &positions,
        &frames,
        &[None],
        BlockLeaves::Derived,
    )?;
    assert_eq!(committed.result.carried, 1);
    receive_at_both(&mut group, &committed, &positions)?;
    let moved = group
        .committer
        .group_context_extension()?
        .ok_or("the group carries 0xFF02")?
        .key_positions_hash;
    assert_ne!(
        moved, founded.key_positions_hash,
        "the proposal moved key_positions_hash"
    );
    let [first, second] = group.receivers.as_slice() else {
        return Err("two receivers".into());
    };
    for (who, member) in [
        ("committer", &group.committer),
        ("first receiver", first),
        ("second receiver", second),
    ] {
        let after = member
            .group_context_extension()?
            .ok_or("the group carries 0xFF02")?;
        assert_eq!(member.epoch()?, 2, "{who}: the Commit merged");
        assert_eq!(after.key_positions_hash, moved, "{who}");
        assert_eq!(after.ttl_secs, Some(FOUNDED_TTL_SECS), "{who}");
        assert_eq!(after.promotion_policy, 1, "{who}");
    }
    Ok(())
}

/// Spec 05 §5.13.3 rule 11: a key-position Commit whose
/// `GroupContextExtensions` proposal also changes `ttl_secs` is refused by
/// the committer's own admission in `commit_key_positions`, naming
/// `ttl_secs`, and the committer keeps its epoch, no pending Commit, and its
/// committed extension.
#[test]
fn a_key_position_commit_that_changes_ttl_secs_is_refused() -> TestResult {
    let founded = ttl_founding_extension()?;
    let frames = small_frames(1, 91)?;
    let frames = decoded(&frames)?;
    let positions = KeyPositions::default();
    let mut group = group_on(3, &founded)?;
    let committer = Committer::of(&group, positions)?;
    let bodies = bodies(&frames)?;
    let epoch = group.committer.epoch()?;
    let refused = commit_key_positions(
        &mut group.committer,
        CTX,
        input(&frames, &[None]),
        &mut |n| {
            let fail = |e: String| MlsError::CommitProcessingFailed(e);
            let (prefix, _) = committer
                .prefix(&bodies, n, BlockLeaves::Derived)
                .map_err(|e| fail(e.to_string()))?;
            let mut changed =
                crate::context_extension::extract_context_params(&prefix.group_context_extensions)?
                    .ok_or_else(|| fail("the prefix carries 0xFF02".to_owned()))?;
            changed.ttl_secs = Some(2 * FOUNDED_TTL_SECS);
            Ok(KeyPositionPrefix {
                group_context_extensions: with_extension(
                    &prefix.group_context_extensions,
                    &changed,
                )
                .map_err(|e| fail(e.to_string()))?,
                ..prefix
            })
        },
        &SystemClock,
    );
    assert!(
        matches!(
            &refused,
            Err(MlsError::ContextExtensionRefused(
                crate::ContextExtensionRefusal::GenesisChanged(
                    scp_protocol::context::ScpContextBindingError::GenesisFieldChanged {
                        field: "ttl_secs"
                    }
                )
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(group.committer.epoch()?, epoch, "the epoch is unchanged");
    assert!(group.committer.inner()?.pending_commit().is_none());
    assert_eq!(group.committer.group_context_extension()?, Some(founded));
    Ok(())
}
