//! Fixtures of the check-set tests: the identities whose leaves the tests
//! check, the two receivers' merged key positions, the leaves the mints
//! build, and leaves forged to break one check each.
//!
//! **Receivers.** Each receiver builds its [`MergedPositions`] on its own,
//! from [`KeyPositions::default`], through [`KeyPositions::apply_commit`]
//! and [`scp_protocol::context::key_positions::AppliedKeyPositions::merge`],
//! over two runs of Commits:
//! - The main run. The committer C stages X, Z and W from their key-event
//!   logs in epoch 1; an Add Commit in epoch 2 seats them and adds Y's leaf,
//!   which no position names; a Commit in epoch 3 carries W's second branch,
//!   which leaves W Contested. The Add Commit's merged positions judge Add
//!   and creation leaves, and the epoch-3 Commit's judge replacements and
//!   the Add of a Contested identity.
//! - The re-attach run, for V alone. C stages V's first branch, an Add seats
//!   V, a Commit removes V's leaf, so V's position is no longer held, C
//!   presents V's second branch, which diverges below the first one's head,
//!   and an Add seats V again. That Add re-attaches V's position from its
//!   non-empty `presented`, so check 1 reads the adder's `member:invite` at
//!   the `Add` site and at no other.
//!
//! Both receivers take one route through the same Commits, which is the
//! sheet's "two independently built `MergedPositions` fed the same bytes":
//! `KeyPositions` has no serialized form a second route could restore
//! from, and another split of the Commits records other epochs. The
//! agreement assertion in [`at_both`] therefore compares two runs of one
//! pure function over equal inputs.
//!
//! **Identities.** X's log is an inception whose `#active` key is a P-256
//! key an in-memory custody generated. Z's log rotates its custody key
//! `Superseded`, and every Z leaf is attested under the superseded key. Y
//! has a key-event-free identifier. W's two branches each rotate its
//! inception key to another custody key. V's first branch rotates once and
//! its second rotates twice, and V's leaves are attested under the second
//! branch's last key. H is the leaf operator of a context leaf. Every
//! attestation is signed through a [`CompositeCustodySigner`].
//!
//! **Forged leaves.** A forged leaf is built by `openmls` twice under one
//! random tape: pass 1 records every draw and reads the leaf's keys; the
//! fixture fills an attestation over those keys, applies the row's break,
//! and signs it through custody; pass 2 replays the draws and builds the
//! same leaf with that attestation in `0xFF03`. A forged replacement leaf
//! is built in a group with no `RequiredCapabilities`, because `openmls`
//! refuses to build an own leaf that omits a required type, and the
//! capability row needs one; the check reads only the leaf and the leaf it
//! replaces.

use std::sync::{Arc, Mutex};

use crate::crypto_provider::ScpMlsCrypto;
use crate::leaf_key::LeafSigner;
use openmls::prelude::{
    BasicCredential, Capabilities, CredentialType, CredentialWithKey, Extension, Extensions,
    KeyPackage, LeafNode, LeafNodeParameters, MlsGroup, MlsGroupCreateConfig, NewSignerBundle,
    Proposal, ProposalType, UnknownExtension,
};
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::random::OpenMlsRand;
use scp_clock::{Clock, SystemClock};
use scp_crypto::composite::CompositePublicKey;
use scp_did::{CustodyType, DID, Identifier, KeyCondition};
use scp_event_log::leaf::{Actor, ContextLeafInputs, Event};
use scp_event_log::payload::{MembershipChangePayload, encode_payload};
use scp_event_log::{EventPayload, EventType};
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::{CompositeCustodySigner, KeyCustody, KeyType};
use scp_protocol::context::governance::GovernanceModelConfig;
use scp_protocol::context::governance::state::{GenesisGovernance, GovernanceState};
use scp_protocol::context::governance::wire::GovernanceBody;
use scp_protocol::context::key_positions::{
    Adder, CommitContents, EpochTree, KeyHistoryAdvance, KeyPositionCommit, KeyPositionMerge,
    KeyPositions, LeafChanges, LeafEntryVerdict, LeafRole, MergedPositions,
};
use scp_protocol::context::leaf_owner::{LeafOwner, classify_leaf};
use scp_protocol::context::outlets::OutletRegistrationPolicy;
use scp_protocol::context::params::{CeilingPolicy, ContextMode, MemoryScope};
use scp_protocol::context::roles::{Capability, CapabilityCeiling};
use scp_protocol::context::{ActorContextExtension, ScpContextGenesis};
use scp_protocol::node::key_events::{decode_key_event_frame, encode_key_event_frame};
use scp_protocol::test_kel::{Identity, Inception, commitment, incept_from};
use sha2::{Digest as _, Sha256};

use super::{LeafCheck, LeafCheckError, LeafCheckSite};
use crate::attested_mint::{
    AttestationSigner as _, AttestedCommit, ContextLeafFounding, KeyPackageMint, ReplacementMint,
    commit_with_attested_path, found_attested_group, merge_attested_commit,
    mint_attested_key_package, propose_attested_update,
};
use crate::capabilities::scp_leaf_capabilities;
use crate::credential::LeafCredential;
use crate::governance_leaf_block::GovernanceLeafBlockInput;
use crate::group::{
    PendingSigners, SCP_CIPHERSUITE, SCP_MAX_PAST_EPOCHS, ScpMlsGroup, join_group_from_bytes,
};
use crate::keypackage_attestation::composite::InitKeyBinding;
use crate::keypackage_attestation::{MAX_KEYPACKAGE_ATTESTATION_LIFETIME, leaf_encryption_key};
use crate::leaf_attestation::{LeafAttestation, UnsignedLeafAttestation};
use crate::lifetime::key_package_lifetime;
use crate::provider::{InMemoryMlsProvider, InMemoryMlsStorage};
use crate::wrapping_extension::make_wrapping_key_extension;

/// A test's result, with any error boxed.
pub(super) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A check's verdict.
pub(super) type Verdict = Result<LeafEntryVerdict, LeafCheckError>;

type Custody = CompositeCustodySigner<InMemoryKeyCustody>;

const BLOCK: GovernanceLeafBlockInput<'static> = GovernanceLeafBlockInput::empty("ctx:leaf-checks");

/// The committer of every receiver Commit, whose role holds
/// `member:invite`.
const COMMITTER: Identifier = Identifier::from_bytes([0xC0; 32]);

/// The leaf index of the context leaf in every receiver tree.
pub(super) const CONTEXT_LEAF_INDEX: u32 = 0;

/// The leaf indices of X, Z, Y and W in the main run's tree; C sits at 1.
pub(super) const X_INDEX: u32 = 2;
pub(super) const Z_INDEX: u32 = 3;
pub(super) const Y_INDEX: u32 = 4;
pub(super) const W_INDEX: u32 = 5;

/// V's leaf index in the re-attach run's tree.
pub(super) const V_INDEX: u32 = 2;

/// An identifier no governance state of the fixture names.
const NON_MEMBER: Identifier = Identifier::from_bytes([0xD0; 32]);

/// An attesting custody port and the composite key the custody reports
/// for it.
pub(super) struct Port {
    pub(super) signer: Custody,
    pub(super) key: CompositePublicKey,
}

/// A port over a composite key a fresh in-memory custody generates.
pub(super) async fn port() -> TestResult<Port> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::CompositeSigning).await?;
    let key = CompositePublicKey::from_bytes(custody.public_key(&handle).await?.as_bytes())?;
    let signer = CompositeCustodySigner::new(custody, handle).await?;
    Ok(Port { signer, key })
}

/// A fresh MLKEM1024-P384 wrapping key.
pub(super) fn wrapping_key() -> scp_crypto::mlkem1024p384::MlKem1024P384PublicKey {
    crate::test_wrapping::fresh_wrapping_key()
}

/// An identity a checked leaf belongs to: its identifier, the role its
/// leaves name, the port its leaves are attested through, its wrapping key,
/// and, for a member, a `KeyPackage` the `KeyPackage` mint built for it,
/// whose leaf a replacement replaces.
pub(super) struct Subject {
    pub(super) identifier: Identifier,
    pub(super) role: LeafRole,
    pub(super) port: Port,
    pub(super) wrapping: scp_crypto::mlkem1024p384::MlKem1024P384PublicKey,
    pub(super) key_package: Option<KeyPackage>,
}

impl Subject {
    /// The leaf of the subject's minted `KeyPackage`.
    pub(super) fn leaf(&self) -> TestResult<&LeafNode> {
        Ok(self
            .key_package
            .as_ref()
            .ok_or("the subject has no KeyPackage")?
            .leaf_node())
    }
}

/// A copy of `signer`, so two groups sign under one leaf key.
fn copy_signer(signer: &LeafSigner) -> LeafSigner {
    signer.clone()
}

/// Mints a `KeyPackage` for `identifier` through `port`, under `clock`.
async fn minted(
    identifier: &Identifier,
    port: &Port,
    wrapping: &scp_crypto::mlkem1024p384::MlKem1024P384PublicKey,
    clock: &dyn Clock,
) -> TestResult<crate::attested_mint::MintedKeyPackage> {
    Ok(mint_attested_key_package(KeyPackageMint {
        identifier,
        wrapping_key: wrapping,
        clock,
        signer: &port.signer,
    })
    .await?)
}

/// The context extension the founder's group binds.
fn context_extension() -> TestResult<ActorContextExtension> {
    let governance = GovernanceModelConfig::Threshold {
        signers: vec![DID::from("did:dht:z6MkAlice".to_owned())],
        threshold: 1,
        voting_window_secs: 86_400,
    };
    let ceiling = CapabilityCeiling::new([Capability::MessagesRead]);
    Ok(ActorContextExtension::for_root(ScpContextGenesis {
        context_id: "ctx:leaf-checks".to_owned(),
        creator_did: DID::from("did:dht:z6MkAlice".to_owned()),
        creation_timestamp_secs: 1_700_000_000,
        mode: ContextMode::Encrypted,
        ttl: None,
        promotion_policy: scp_protocol::context::params::PromotionPolicy::NoPromotion,
        governance: &governance,
        ceiling_policy: CeilingPolicy::Immutable,
        ceiling: &ceiling,
        key_positions: &KeyPositions::default(),
    })?)
}

/// Everything a check-set test reads: the subjects, the context leaf's
/// operator H, a port no identity attests under, X's group, the group
/// forged replacements are built in, and the two receivers.
pub(super) struct Fixture {
    pub(super) x: Subject,
    pub(super) z: Subject,
    pub(super) y: Subject,
    /// W under its first branch's key, which W's minted `KeyPackage` names.
    pub(super) w: Subject,
    /// W under its second branch's key.
    pub(super) w_changed: Subject,
    /// V under its second branch's last key.
    pub(super) v: Subject,
    pub(super) host: Subject,
    pub(super) stranger: Port,
    /// The context leaf of the group `found_attested_group` founded under
    /// H's port.
    pub(super) context_leaf: LeafNode,
    /// X's group: the founder's group after X's `KeyPackage` was added,
    /// joined from the Welcome, so X's own leaf is X's `KeyPackage` leaf.
    pub(super) x_group: ScpMlsGroup,
    /// A one-member group whose own leaf is under X's `KeyPackage` signer,
    /// with no `RequiredCapabilities`.
    forge_group: ScpMlsGroup,
    pub(super) receivers: [Receiver; 2],
    /// The governance state of the Add Commit's sending epoch.
    governance: GovernanceState,
}

impl Fixture {
    /// The fixture, built on the heap: its future holds every subject's
    /// mint.
    pub(super) async fn new() -> TestResult<Self> {
        Box::pin(Self::build()).await
    }

    async fn build() -> TestResult<Self> {
        let (x_port, z_port, z_next, host_port) =
            (port().await?, port().await?, port().await?, port().await?);
        let x_log = log(&x_port, 0x11)?;
        let z_log = rotated(log(&z_port, 0x12)?, &z_next)?;
        let y_identifier = Identifier::from_bytes(rand::random());
        let host_identifier = Identifier::from_bytes(rand::random());
        let (w_root, w_first, w_second) = (port().await?, port().await?, port().await?);
        let w_inception = log(&w_root, 0x13)?;
        let w_branches = [
            rotated(w_inception.clone(), &w_first)?,
            rotated(w_inception, &w_second)?,
        ];
        let (v_root, v_first, v_middle, v_last) =
            (port().await?, port().await?, port().await?, port().await?);
        let v_inception = log(&v_root, 0x14)?;
        let v_branches = [
            rotated(v_inception.clone(), &v_first)?,
            rotated(rotated(v_inception, &v_middle)?, &v_last)?,
        ];

        let x_wrapping = wrapping_key();
        let x_minted = Box::pin(minted(
            &x_log.identifier,
            &x_port,
            &x_wrapping,
            &SystemClock,
        ))
        .await?;
        let x_key_package = x_minted.bundle.key_package().clone();
        let forge_group = forge_group(&x_log.identifier, copy_signer(&x_minted.leaf_signer))?;

        let host_wrapping = wrapping_key();
        let (context_leaf, x_group) = Box::pin(found_and_join(
            &host_identifier,
            &host_port,
            &host_wrapping,
            x_key_package.clone(),
            x_minted,
        ))
        .await?;

        let logs = Logs {
            x: &x_log,
            z: &z_log,
            y: &y_identifier,
            w: &w_branches,
            v: &v_branches,
        };
        let receivers = [Receiver::new(&logs)?, Receiver::new(&logs)?];
        let w_identifier = w_branches[0].identifier;
        Ok(Self {
            x: Subject {
                identifier: x_log.identifier,
                role: LeafRole::Active,
                port: x_port,
                wrapping: x_wrapping,
                key_package: Some(x_key_package),
            },
            z: member(z_log.identifier, z_port).await?,
            y: member(y_identifier, port().await?).await?,
            w: member(w_identifier, w_first).await?,
            w_changed: Subject {
                key_package: None,
                ..member(w_identifier, w_second).await?
            },
            v: member(v_branches[1].identifier, v_last).await?,
            host: Subject {
                identifier: host_identifier,
                role: LeafRole::Host,
                port: host_port,
                wrapping: host_wrapping,
                key_package: None,
            },
            stranger: port().await?,
            context_leaf,
            x_group,
            forge_group,
            receivers,
            governance: governance()?,
        })
    }

    /// The adder of every Add: C, which proposed the `AddMember` in the
    /// Add Commit's sending epoch.
    pub(super) const fn adder(&self) -> Adder<'_> {
        Adder {
            proposer: &COMMITTER,
            governance: &self.governance,
        }
    }

    /// An adder whose `proposer` holds no role in the sending epoch, so no
    /// `member:invite`.
    pub(super) const fn adder_without_invite(&self) -> Adder<'_> {
        Adder {
            proposer: &NON_MEMBER,
            governance: &self.governance,
        }
    }
}

/// A member subject: `identifier` in the `#active` role, attested through
/// `port`, with a fresh wrapping key and a `KeyPackage` the mint built.
async fn member(identifier: Identifier, port: Port) -> TestResult<Subject> {
    let wrapping = wrapping_key();
    let key_package = minted(&identifier, &port, &wrapping, &SystemClock)
        .await?
        .bundle
        .key_package()
        .clone();
    Ok(Subject {
        identifier,
        role: LeafRole::Active,
        port,
        wrapping,
        key_package: Some(key_package),
    })
}

/// `identity`'s log with one rotation to `port`'s key, the earlier key
/// `Superseded`.
fn rotated(identity: Identity, port: &Port) -> TestResult<Identity> {
    identity
        .rotate_to(port.key.clone(), KeyCondition::Superseded)
        .map_err(|e| e.to_string().into())
}

/// Founds a group under the context leaf operator `host`, adds X's minted
/// `KeyPackage` through an attested path, and joins X from the Welcome.
/// Returns the founded context leaf and X's group.
async fn found_and_join(
    host: &Identifier,
    host_port: &Port,
    host_wrapping: &scp_crypto::mlkem1024p384::MlKem1024P384PublicKey,
    x_key_package: KeyPackage,
    x_minted: crate::attested_mint::MintedKeyPackage,
) -> TestResult<(LeafNode, ScpMlsGroup)> {
    let mut founder = found_attested_group(ContextLeafFounding {
        leaf_operator: host,
        wrapping_key: host_wrapping,
        context_extension: &context_extension()?,
        clock: &SystemClock,
        host_signer: &host_port.signer,
    })
    .await?;
    let context_leaf = founder
        .inner()?
        .own_leaf_node()
        .ok_or("the founded group has no own leaf")?
        .clone();
    let AttestedCommit { welcome, .. } = commit_with_attested_path(
        &mut founder,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &SystemClock,
            signer: &host_port.signer,
        },
        |builder| builder.propose_adds([x_key_package.clone()]),
    )
    .await?;
    merge_attested_commit(&mut founder)?;
    let x_group = join_group_from_bytes(
        &welcome.ok_or("the Add made no Welcome")?,
        x_minted.provider,
        x_minted.leaf_signer,
        &SystemClock,
    )?;
    Ok((context_leaf, x_group))
}

/// A key-event log whose inception lists `port`'s key as `#active`; `root`
/// seeds the root key, so each log has its own identifier.
fn log(port: &Port, root: u8) -> TestResult<Identity> {
    incept_from(Inception {
        root,
        active: port.key.clone(),
        host: None,
        commitment: commitment(root.wrapping_add(0x80)).map_err(|e| e.to_string())?,
        custody_type: CustodyType::Software,
    })
    .map_err(|e| e.to_string().into())
}

/// The credential bytes of a leaf of `identifier` in `role`.
pub(super) fn credential(identifier: &Identifier, role: LeafRole) -> TestResult<Vec<u8>> {
    Ok(LeafCredential {
        identifier: *identifier,
        role,
    }
    .to_bytes()?)
}

fn credential_with_key(credential: &[u8], signer: &LeafSigner) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(credential.to_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    }
}

/// The one-member group forged replacements are built in: its own leaf is
/// under `signer` and names `identifier`, and its group context carries no
/// `RequiredCapabilities`.
fn forge_group(identifier: &Identifier, signer: LeafSigner) -> TestResult<ScpMlsGroup> {
    let provider = InMemoryMlsProvider::default();
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SCP_CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(SCP_MAX_PAST_EPOCHS)
        .capabilities(scp_leaf_capabilities())
        .with_leaf_node_extensions(Extensions::single(make_wrapping_key_extension(
            &wrapping_key(),
        ))?)?
        .build();
    let group = MlsGroup::new(
        &provider,
        &signer,
        &config,
        credential_with_key(&credential(identifier, LeafRole::Active)?, &signer),
    )?;
    Ok(ScpMlsGroup::from_parts(
        group,
        provider,
        signer,
        PendingSigners::none(),
    )?)
}

// ---------------------------------------------------------------------------
// Receivers
// ---------------------------------------------------------------------------

/// The key-event logs a receiver's positions record.
struct Logs<'a> {
    x: &'a Identity,
    z: &'a Identity,
    y: &'a Identifier,
    /// W's two branches, which diverge after W's inception.
    w: &'a [Identity; 2],
    /// V's two branches, which diverge after V's inception.
    v: &'a [Identity; 2],
}

/// One receiver: its merged positions for the main run's Add Commit and
/// for the Commit after it, and their tree; and its merged positions for
/// the re-attach run's last Add, and that Add's tree.
pub(super) struct Receiver {
    pub(super) add: MergedPositions,
    pub(super) steady: MergedPositions,
    pub(super) tree: EpochTree,
    pub(super) reattach: MergedPositions,
    pub(super) reattach_tree: EpochTree,
}

/// The epoch the main run's Add Commit creates.
pub(super) const ADD_EPOCH: u64 = 3;

/// The epoch the Commit after it creates.
const STEADY_EPOCH: u64 = 4;

/// The epoch the re-attach run's last Add creates.
const REATTACH_EPOCH: u64 = 6;

/// The merged positions a check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    /// The main run's Add Commit.
    Add,
    /// The main run's Commit after it, in which W is Contested.
    Steady,
    /// The re-attach run's last Add.
    Reattach,
}

impl Stage {
    /// The stage a site reads by default: the Add Commit for a creation or
    /// an Add, the Commit after it for a replacement.
    const fn of(site: &LeafCheckSite<'_>) -> Self {
        match site {
            LeafCheckSite::Creation { .. } | LeafCheckSite::Add { .. } => Self::Add,
            LeafCheckSite::UpdatePath { .. } | LeafCheckSite::UpdateProposal { .. } => Self::Steady,
        }
    }
}

/// The `KeyPositionRecorded` leaves of a Commit's derived payloads, which C
/// sends.
fn recorded(
    derived: &[scp_event_log::payload::KeyPositionRecordedPayload],
) -> TestResult<Vec<Event>> {
    derived
        .iter()
        .zip(1..)
        .map(|(payload, sequence)| {
            leaf(
                EventType::KeyPositionRecorded,
                Actor::Identity(COMMITTER),
                sequence,
                payload.encode(),
            )
        })
        .collect()
}

/// The `MemberJoined` leaf of an Add that seats `identifier`.
fn seat(identifier: &Identifier, sequence: u64) -> TestResult<Event> {
    leaf(
        EventType::MemberJoined,
        Actor::Context([0x11; 32]),
        sequence,
        encode_payload(&MembershipChangePayload {
            subject_did: identifier.to_string(),
            role_name: "admin".to_owned(),
        })?,
    )
}

impl Receiver {
    /// The receiver's positions after both runs.
    fn new(logs: &Logs<'_>) -> TestResult<Self> {
        let governance = governance()?;
        let [w_first, w_second] = logs.w;
        let (x, z, w) = (logs.x.identifier, logs.z.identifier, w_first.identifier);
        let staging_tree = EpochTree::for_test(&[COMMITTER]);
        let tree = EpochTree::for_test(&[COMMITTER, x, z, *logs.y, w]);
        let advances = [advance(logs.x)?, advance(logs.z)?, advance(w_first)?];
        let advances: Vec<&[u8]> = advances.iter().map(Vec::as_slice).collect();
        let staged = run(
            &KeyPositions::default(),
            &governance,
            (1, &staging_tree, &staging_tree),
            &advances,
            &recorded,
        )?
        .install_epoch();
        let seats = |_: &[scp_event_log::payload::KeyPositionRecordedPayload]| {
            Ok(vec![seat(&x, 1)?, seat(&z, 2)?, seat(&w, 3)?])
        };
        let add = run(&staged, &governance, (2, &staging_tree, &tree), &[], &seats)?;
        let seated = run(&staged, &governance, (2, &staging_tree, &tree), &[], &seats)?;
        let branch = tail(w_second, 1)?;
        let steady = run(
            &seated.install_epoch(),
            &governance,
            (3, &tree, &tree),
            &[&branch],
            &recorded,
        )?;
        let (reattach, reattach_tree) = reattached(logs.v, &governance)?;
        Ok(Self {
            add,
            steady,
            tree,
            reattach,
            reattach_tree,
        })
    }

    /// The check of `site` at `leaf_index`, against the merged positions
    /// and tree of `stage`.
    fn check<'a>(
        &'a self,
        site: LeafCheckSite<'a>,
        leaf_index: u32,
        stage: Stage,
    ) -> LeafCheck<'a> {
        let (merged, created_tree, epoch) = match stage {
            Stage::Add => (&self.add, &self.tree, ADD_EPOCH),
            Stage::Steady => (&self.steady, &self.tree, STEADY_EPOCH),
            Stage::Reattach => (&self.reattach, &self.reattach_tree, REATTACH_EPOCH),
        };
        LeafCheck {
            site,
            leaf_index,
            merged,
            created_tree,
            epoch,
        }
    }
}

/// The re-attach run over V's two branches: C stages the first in epoch 1,
/// an Add seats V in epoch 2, a Commit in epoch 3 removes V's leaf, C
/// presents the second branch in epoch 4, and an Add in epoch 5 seats V
/// again. Returns that Add's merged positions and its tree.
fn reattached(
    branches: &[Identity; 2],
    governance: &GovernanceState,
) -> TestResult<(MergedPositions, EpochTree)> {
    let [first, second] = branches;
    let v = first.identifier;
    let without = EpochTree::for_test(&[COMMITTER]);
    let with = EpochTree::for_test(&[COMMITTER, v]);
    let seats = |_: &[scp_event_log::payload::KeyPositionRecordedPayload]| Ok(vec![seat(&v, 1)?]);
    let none = |_: &[scp_event_log::payload::KeyPositionRecordedPayload]| Ok(Vec::new());
    let first = advance(first)?;
    let second = advance(second)?;
    let staged = run(
        &KeyPositions::default(),
        governance,
        (1, &without, &without),
        &[&first],
        &recorded,
    )?
    .install_epoch();
    let seated = run(&staged, governance, (2, &without, &with), &[], &seats)?.install_epoch();
    let removed = run(&seated, governance, (3, &with, &without), &[], &none)?.install_epoch();
    let presented = run(
        &removed,
        governance,
        (4, &without, &without),
        &[&second],
        &recorded,
    )?
    .install_epoch();
    let merged = run(&presented, governance, (5, &without, &with), &[], &seats)?;
    Ok((merged, with))
}

/// The governance state in which C joined as `admin`, which holds
/// `member:invite`.
pub(super) fn governance() -> TestResult<GovernanceState> {
    let genesis = GenesisGovernance {
        mode: ContextMode::Encrypted,
        custom_roles: Vec::new(),
        ceiling: CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::RoleAssign,
        ]),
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
    let joined = leaf(
        EventType::MemberJoined,
        Actor::Context([0x11; 32]),
        0,
        encode_payload(&MembershipChangePayload {
            subject_did: COMMITTER.to_string(),
            role_name: "admin".to_owned(),
        })?,
    )?;
    Ok(GovernanceState::from_leaves(genesis, [&joined])?)
}

fn leaf(
    event_type: EventType,
    actor_did: Actor,
    sequence: u64,
    payload: EventPayload,
) -> TestResult<Event> {
    Ok(Event::context_leaf(ContextLeafInputs {
        event_type,
        actor_did,
        timestamp: 1_700_000_000,
        sequence,
        payload,
        prev_hash: [0; 32],
    })?)
}

/// The `KeyHistoryAdvance` body of `identity`'s whole log.
fn advance(identity: &Identity) -> TestResult<Vec<u8>> {
    tail(identity, 0)
}

/// The `KeyHistoryAdvance` body of `identity`'s log from `first_sequence`
/// on.
fn tail(identity: &Identity, first_sequence: usize) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity
        .units()
        .iter()
        .skip(first_sequence)
        .map(Vec::as_slice)
        .collect();
    let frame =
        encode_key_event_frame(&identity.identifier, u64::try_from(first_sequence)?, &units)?;
    Ok(KeyHistoryAdvance::encode(&decode_key_event_frame(&frame)?)?)
}

/// The leaves a Commit carries, from the payloads its advances derive.
type Leaves<'f> =
    &'f dyn Fn(&[scp_event_log::payload::KeyPositionRecordedPayload]) -> TestResult<Vec<Event>>;

/// `apply_commit` and `merge` of one Commit C sends at `epoch` from
/// `trees.1`, creating `trees.2`.
fn run(
    positions: &KeyPositions,
    governance: &GovernanceState,
    trees: (u64, &EpochTree, &EpochTree),
    advances: &[&[u8]],
    leaves: Leaves<'_>,
) -> TestResult<MergedPositions> {
    let (sending_epoch, tree, created_tree) = trees;
    let body = GovernanceBody::NoProposal {
        leaves: Vec::new(),
        reset_requests: Vec::new(),
    };
    let applied = positions.apply_commit(KeyPositionCommit {
        sending_epoch,
        governance,
        tree,
        sender_leaf_index: 1,
        contents: CommitContents {
            body: Some(&body),
            adds: 0,
            removes: 0,
            group_context_extensions: 1,
        },
        advances,
    })?;
    let events = leaves(applied.derived_leaves())?;
    let owners: Vec<LeafOwner<'_>> = events.iter().map(classify_leaf).collect();
    Ok(applied.merge(KeyPositionMerge {
        leaves: &owners,
        created_tree,
        leaf_changes: LeafChanges {
            committer_leaf_index: 1,
            removed: &[],
            reseat: None,
        },
    })?)
}

/// The verdict both receivers give `site` at `leaf_index`, against the
/// stage the site reads by default. Asserts that the two agree.
pub(super) fn at_both(fixture: &Fixture, site: LeafCheckSite<'_>, leaf_index: u32) -> Verdict {
    at_both_in(fixture, site, leaf_index, Stage::of(&site))
}

/// The verdict both receivers give `site` at `leaf_index`, against
/// `stage`. Asserts that the two agree.
pub(super) fn at_both_in(
    fixture: &Fixture,
    site: LeafCheckSite<'_>,
    leaf_index: u32,
    stage: Stage,
) -> Verdict {
    let [first, second] = &fixture.receivers;
    let verdict = super::check_attested_leaf(first.check(site, leaf_index, stage));
    assert_eq!(
        verdict,
        super::check_attested_leaf(second.check(site, leaf_index, stage)),
        "the two receivers check the leaf differently"
    );
    verdict
}

// ---------------------------------------------------------------------------
// The mints' leaves
// ---------------------------------------------------------------------------

/// An Update-proposal leaf X's group mints under `clock`, with the
/// attestation it carries.
pub(super) async fn minted_update(
    fixture: &Fixture,
    clock: &dyn Clock,
) -> TestResult<(LeafNode, LeafAttestation)> {
    let mut group = ScpMlsGroup::deserialize_state(&fixture.x_group.serialize_state()?)?;
    let update = propose_attested_update(
        &mut group,
        ReplacementMint {
            wrapping_key: None,
            clock,
            signer: &fixture.x.port.signer,
        },
    )
    .await?;
    let leaf = group
        .inner()?
        .pending_proposals()
        .find_map(|queued| match queued.proposal() {
            Proposal::Update(update) => Some(update.leaf_node().clone()),
            _ => None,
        })
        .ok_or("no Update proposal")?;
    Ok((leaf, update.attestation))
}

/// An `UpdatePath` leaf X's group mints, with the attestation it carries.
pub(super) async fn minted_path(fixture: &Fixture) -> TestResult<(LeafNode, LeafAttestation)> {
    let mut group = ScpMlsGroup::deserialize_state(&fixture.x_group.serialize_state()?)?;
    let commit = commit_with_attested_path(
        &mut group,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &SystemClock,
            signer: &fixture.x.port.signer,
        },
        |builder| builder,
    )
    .await?;
    let leaf = group
        .inner()?
        .pending_commit()
        .and_then(|staged| staged.update_path_leaf_node())
        .ok_or("no UpdatePath")?
        .clone();
    Ok((leaf, commit.attestation))
}

/// A `KeyPackage` the mint builds for X under `clock`.
pub(super) async fn minted_key_package(
    fixture: &Fixture,
    clock: &dyn Clock,
) -> TestResult<(KeyPackage, LeafAttestation)> {
    let minted = minted(
        &fixture.x.identifier,
        &fixture.x.port,
        &fixture.x.wrapping,
        clock,
    )
    .await?;
    Ok((minted.bundle.key_package().clone(), minted.attestation))
}

// ---------------------------------------------------------------------------
// Forged leaves
// ---------------------------------------------------------------------------

/// The one check a forged leaf breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Break {
    /// The leaf carries no `0xFF03`.
    NoAttestation,
    /// The body's `active_key_algorithm` byte is `0x02`.
    Algorithm,
    /// Check 3: a key other than `active_key` signs.
    OtherSigner,
    /// Check 13: `expires_at == issued_at`.
    ExpiresAtIssued,
    /// Check 12: the window is one second longer than the cap.
    WindowTooLong,
    /// Check 4: the preimage's `leaf_signature_key` names another key, so
    /// the signature is over other bytes than the leaf gives.
    SignatureKey,
    /// Check 4b: the capabilities omit `0xF000`.
    NoF000,
    /// Check 5: the preimage's `leaf_encryption_key` names another key.
    EncryptionKey,
    /// Check 6: the leaf carries no `0xFF01`.
    WrappingAbsent,
    /// Check 6: the leaf's `0xFF01` is not the wrapping key signed.
    WrappingOther,
    /// The credential bytes are not a leaf credential.
    CredentialGarbage,
    /// Check 9: the credential names another identifier.
    CredentialIdentifier,
    /// Check 10: the credential names the other role.
    CredentialRole,
    /// The body's binding byte is the other source's: `0x00` on a
    /// `key_package` leaf, `0x01` on an `update` or `commit` leaf.
    Binding,
    /// Check 11: `expires_at` is one second before `Lifetime.not_after`.
    Window,
    /// Check 7: field 4 is `SHA-256(leaf_encryption_key)`, as a harvested
    /// context-leaf attestation's is, and the `KeyPackage`'s `init_key` is
    /// another key.
    InitKey,
    /// Check 8: the `KeyPackage`'s `init_key` is its leaf's
    /// `encryption_key`.
    InitEqualsEncryption,
    /// Check 4a: the replacement keeps the replaced leaf's signer.
    ReuseSigner,
    /// The attestation names the other role, and the credential follows it.
    OtherRole,
}

/// What a forged leaf is built from.
struct Forge<'a> {
    attestation: Option<&'a (dyn Fn(&mut UnsignedLeafAttestation) + Sync)>,
    signing: &'a Port,
    subject: &'a Subject,
    role: LeafRole,
    credential: Vec<u8>,
    capabilities: Capabilities,
    leaf_wrapping: Option<scp_crypto::mlkem1024p384::MlKem1024P384PublicKey>,
    attest: bool,
    algorithm_byte: Option<u8>,
    init_equals_encryption: bool,
    reuse_signer: bool,
}

/// SCP's leaf capabilities without proposal type `0xF000`.
fn capabilities_without_f000() -> Capabilities {
    let full = scp_leaf_capabilities();
    let proposals: Vec<ProposalType> = full
        .proposals()
        .iter()
        .copied()
        .filter(|t| *t != ProposalType::Custom(0xF000))
        .collect();
    let ciphersuites: Vec<_> = full
        .ciphersuites()
        .iter()
        .filter_map(|c| openmls::prelude::Ciphersuite::try_from(*c).ok())
        .collect();
    Capabilities::new(
        None,
        Some(&ciphersuites),
        Some(full.extensions()),
        Some(&proposals),
        Some(&[CredentialType::Basic]),
    )
}

/// A fresh MLKEM1024-P384 key, which no leaf of a test holds.
fn other_point() -> scp_crypto::mlkem1024p384::MlKem1024P384PublicKey {
    wrapping_key()
}

/// A fresh composite key, which no leaf of a test holds.
fn other_signature_key(attestation: &mut UnsignedLeafAttestation) {
    if let Ok(signer) = crate::leaf_key::LeafSigner::generate() {
        attestation.leaf_signature_key = *signer.public();
    }
}

/// A fresh MLKEM1024-P384 key, which no leaf of a test holds.
fn other_encryption_key(attestation: &mut UnsignedLeafAttestation) {
    if let Ok(key) = scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey::generate() {
        attestation.leaf_encryption_key = *key.public_key().as_bytes();
    }
}

fn expires_at_issued(attestation: &mut UnsignedLeafAttestation) {
    attestation.expires_at = attestation.issued_at;
}

fn window_too_long(attestation: &mut UnsignedLeafAttestation) {
    attestation.expires_at = attestation
        .issued_at
        .saturating_add(MAX_KEYPACKAGE_ATTESTATION_LIFETIME + 1);
}

fn window_short_by_one(attestation: &mut UnsignedLeafAttestation) {
    attestation.expires_at = attestation.expires_at.saturating_sub(1);
}

fn init_key_is_encryption_key(attestation: &mut UnsignedLeafAttestation) {
    attestation.init_key_binding = InitKeyBinding::KeyPackage {
        init_key_hash: Sha256::digest(attestation.leaf_encryption_key).into(),
    };
}

/// The other source's binding byte: `0x00` for a `0x01` body, and `0x01`
/// over `SHA-256(leaf_encryption_key)` for a `0x00` body.
fn other_binding(attestation: &mut UnsignedLeafAttestation) {
    attestation.init_key_binding = match attestation.init_key_binding {
        InitKeyBinding::KeyPackage { .. } => InitKeyBinding::LeafOnly,
        InitKeyBinding::LeafOnly => InitKeyBinding::KeyPackage {
            init_key_hash: Sha256::digest(attestation.leaf_encryption_key).into(),
        },
    };
}

const fn other_role(role: LeafRole) -> LeafRole {
    match role {
        LeafRole::Active => LeafRole::Host,
        LeafRole::Host => LeafRole::Active,
    }
}

impl Fixture {
    /// The forge inputs of a leaf of `subject` that breaks `broken`, or of
    /// a valid leaf for `None`.
    fn forge<'a>(&'a self, subject: &'a Subject, broken: Option<Break>) -> TestResult<Forge<'a>> {
        let role = if broken == Some(Break::OtherRole) {
            other_role(subject.role)
        } else {
            subject.role
        };
        let mut forge = Forge {
            attestation: None,
            signing: &subject.port,
            subject,
            role,
            credential: credential(&subject.identifier, role)?,
            capabilities: scp_leaf_capabilities(),
            leaf_wrapping: Some(subject.wrapping.clone()),
            attest: true,
            algorithm_byte: None,
            init_equals_encryption: false,
            reuse_signer: false,
        };
        match broken {
            None | Some(Break::OtherRole) => {}
            Some(Break::NoAttestation) => forge.attest = false,
            Some(Break::Algorithm) => forge.algorithm_byte = Some(0x02),
            Some(Break::OtherSigner) => forge.signing = &self.stranger,
            Some(Break::ExpiresAtIssued) => forge.attestation = Some(&expires_at_issued),
            Some(Break::WindowTooLong) => forge.attestation = Some(&window_too_long),
            Some(Break::SignatureKey) => forge.attestation = Some(&other_signature_key),
            Some(Break::NoF000) => forge.capabilities = capabilities_without_f000(),
            Some(Break::EncryptionKey) => forge.attestation = Some(&other_encryption_key),
            Some(Break::WrappingAbsent) => forge.leaf_wrapping = None,
            Some(Break::WrappingOther) => forge.leaf_wrapping = Some(other_point()),
            Some(Break::CredentialGarbage) => forge.credential = b"not a credential".to_vec(),
            Some(Break::CredentialIdentifier) => {
                forge.credential = credential(&Identifier::from_bytes(rand::random()), role)?;
            }
            Some(Break::CredentialRole) => {
                forge.credential = credential(&subject.identifier, other_role(role))?;
            }
            Some(Break::Binding) => forge.attestation = Some(&other_binding),
            Some(Break::Window) => forge.attestation = Some(&window_short_by_one),
            Some(Break::InitKey) => forge.attestation = Some(&init_key_is_encryption_key),
            Some(Break::InitEqualsEncryption) => forge.init_equals_encryption = true,
            Some(Break::ReuseSigner) => forge.reuse_signer = true,
        }
        Ok(forge)
    }

    /// A `KeyPackage` of `subject` that breaks `broken`.
    pub(super) async fn forged_key_package(
        &self,
        subject: &Subject,
        broken: Option<Break>,
    ) -> TestResult<KeyPackage> {
        let forge = self.forge(subject, broken)?;
        let signer = LeafSigner::new(SCP_CIPHERSUITE.signature_algorithm())?;
        let lifetime = key_package_lifetime(&SystemClock);
        let build = |tape: &Tape, ff03: Option<&[u8]>| -> TestResult<(KeyPackage, Keys)> {
            let storage = InMemoryMlsStorage::default();
            let crypto = ScpMlsCrypto;
            let provider = TapeProvider {
                crypto: &crypto,
                rand: tape,
                storage: &storage,
            };
            let bundle = KeyPackage::builder()
                .leaf_node_capabilities(forge.capabilities.clone())
                .leaf_node_extensions(leaf_extensions(forge.leaf_wrapping.as_ref(), ff03)?)
                .key_package_lifetime(lifetime)
                .build(
                    SCP_CIPHERSUITE,
                    &provider,
                    &signer,
                    credential_with_key(&forge.credential, &signer),
                )?;
            let key_package = bundle.key_package().clone();
            let keys = Keys::of(key_package.leaf_node(), Some(&key_package))?;
            Ok((key_package, keys))
        };
        let recording = Tape::recording();
        let (_, mut keys) = build(&recording, None)?;
        let mut draws = recording.into_draws()?;
        if forge.init_equals_encryption {
            let init = draw_of(&draws, &keys.init)?;
            let encryption = draw_of(&draws, &keys.encryption)?;
            let encryption_draw = draws.get(encryption).ok_or("no draw")?.clone();
            *draws.get_mut(init).ok_or("no draw")? = encryption_draw;
            keys.init = keys.encryption;
        }
        let window = (lifetime.not_before(), lifetime.not_after());
        let body = forge.body(&keys, true, window).await?;
        let replaying = Tape::replaying(draws);
        let (key_package, rebuilt) = build(&replaying, body.as_deref())?;
        if rebuilt != keys {
            return Err("pass 2 built other keys".into());
        }
        Ok(key_package)
    }

    /// An Update-proposal leaf of `subject` that breaks `broken`.
    pub(super) async fn forged_update(
        &self,
        subject: &Subject,
        broken: Option<Break>,
    ) -> TestResult<LeafNode> {
        self.forged_replacement(subject, broken, Replacement::Proposal)
            .await
    }

    /// An `UpdatePath` leaf of `subject` that breaks `broken`.
    pub(super) async fn forged_path(
        &self,
        subject: &Subject,
        broken: Option<Break>,
    ) -> TestResult<LeafNode> {
        self.forged_replacement(subject, broken, Replacement::Path)
            .await
    }

    async fn forged_replacement(
        &self,
        subject: &Subject,
        broken: Option<Break>,
        kind: Replacement,
    ) -> TestResult<LeafNode> {
        let forge = self.forge(subject, broken)?;
        let new_signer = LeafSigner::new(SCP_CIPHERSUITE.signature_algorithm())?;
        let lifetime = key_package_lifetime(&SystemClock);
        let build = |tape: &Tape, ff03: Option<&[u8]>| -> TestResult<(LeafNode, Keys)> {
            let mut copy = ScpMlsGroup::deserialize_state(&self.forge_group.serialize_state()?)?;
            let old_signer = copy.signer.as_ref().ok_or("destroyed")?;
            let g = copy.group.as_mut().ok_or("destroyed")?;
            let provider = TapeProvider {
                crypto: copy.provider.crypto(),
                rand: tape,
                storage: copy.provider.storage(),
            };
            let mut parameters = LeafNodeParameters::builder()
                .with_capabilities(forge.capabilities.clone())
                .with_extensions(leaf_extensions(forge.leaf_wrapping.as_ref(), ff03)?);
            if forge.reuse_signer {
                parameters = parameters
                    .with_credential_with_key(credential_with_key(&forge.credential, old_signer));
            }
            let parameters = parameters.build();
            let bundle = NewSignerBundle {
                signer: &new_signer,
                credential_with_key: credential_with_key(&forge.credential, &new_signer),
            };
            let leaf = match kind {
                Replacement::Proposal => {
                    if forge.reuse_signer {
                        g.propose_self_update(&provider, old_signer, parameters)?;
                    } else {
                        g.propose_self_update_with_new_signer(
                            &provider, old_signer, bundle, parameters,
                        )?;
                    }
                    g.pending_proposals()
                        .find_map(|queued| match queued.proposal() {
                            Proposal::Update(update) => Some(update.leaf_node().clone()),
                            _ => None,
                        })
                        .ok_or("no Update proposal")?
                }
                Replacement::Path => {
                    let builder = g
                        .commit_builder()
                        .force_self_update(true)
                        .leaf_node_parameters(parameters)
                        .load_psks(provider.storage())?;
                    let complete = if forge.reuse_signer {
                        builder.build(provider.rand(), provider.crypto(), old_signer, |_| true)?
                    } else {
                        builder.build_with_new_signer(
                            provider.rand(),
                            provider.crypto(),
                            old_signer,
                            bundle,
                            |_| true,
                        )?
                    };
                    complete.stage_commit(&provider)?;
                    g.pending_commit()
                        .and_then(|staged| staged.update_path_leaf_node())
                        .ok_or("no UpdatePath")?
                        .clone()
                }
            };
            let keys = Keys::of(&leaf, None)?;
            Ok((leaf, keys))
        };
        let recording = Tape::recording();
        let (_, keys) = build(&recording, None)?;
        let window = (lifetime.not_before(), lifetime.not_after());
        let body = forge.body(&keys, false, window).await?;
        let replaying = Tape::replaying(recording.into_draws()?);
        let (leaf, rebuilt) = build(&replaying, body.as_deref())?;
        if rebuilt != keys {
            return Err("pass 2 built other keys".into());
        }
        Ok(leaf)
    }
}

#[derive(Clone, Copy)]
enum Replacement {
    Proposal,
    Path,
}

impl Forge<'_> {
    /// The `0xFF03` body over `keys`, or `None` when the leaf carries none.
    /// `key_package` names the leaf's source: field 4 is `SHA-256` of
    /// `keys.init` on a `key_package` leaf, the binding byte `0x00` on
    /// another (§9.5.2).
    async fn body(
        &self,
        keys: &Keys,
        key_package: bool,
        window: (u64, u64),
    ) -> TestResult<Option<Vec<u8>>> {
        if !self.attest {
            return Ok(None);
        }
        let init_key_binding = if key_package {
            InitKeyBinding::KeyPackage {
                init_key_hash: Sha256::digest(keys.init).into(),
            }
        } else {
            InitKeyBinding::LeafOnly
        };
        let mut unsigned = UnsignedLeafAttestation {
            identifier: self.subject.identifier,
            leaf_signature_key: keys.signature,
            leaf_encryption_key: keys.encryption,
            init_key_binding,
            wrapping_key: self.subject.wrapping.clone(),
            role: self.role,
            active_key: self.subject.port.key.clone(),
            issued_at: window.0,
            expires_at: window.1,
        };
        if let Some(edit) = self.attestation {
            edit(&mut unsigned);
        }
        let signature = self
            .signing
            .signer
            .sign(&unsigned.signing_preimage(), unsigned.signing_context())
            .await?;
        let mut body = unsigned.with_signature(signature).to_extension_body();
        if let Some(byte) = self.algorithm_byte {
            // Field 8 follows `BE32(len) ‖ role` and the 2,689-byte
            // `active_key` (§9.5.2).
            let role_len = match self.role {
                LeafRole::Active => 7,
                LeafRole::Host => 5,
            };
            let offset = 4 + role_len + scp_crypto::composite::PUBLIC_KEY_LEN;
            *body.get_mut(offset).ok_or("short body")? = byte;
        }
        Ok(Some(body))
    }
}

/// The leaf extensions: `0xFF01` when `wrapping` is given, and `0xFF03`
/// carrying `ff03` when it is given.
fn leaf_extensions(
    wrapping: Option<&scp_crypto::mlkem1024p384::MlKem1024P384PublicKey>,
    ff03: Option<&[u8]>,
) -> TestResult<Extensions<LeafNode>> {
    let mut extensions = Vec::new();
    if let Some(wrapping) = wrapping {
        extensions.push(make_wrapping_key_extension(wrapping));
    }
    if let Some(body) = ff03 {
        extensions.push(Extension::Unknown(
            crate::keypackage_attestation::SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE,
            UnknownExtension(body.to_vec()),
        ));
    }
    Ok(Extensions::<LeafNode>::from_vec(extensions)?)
}

/// The keys a built leaf holds; `init_key` is the `KeyPackage`'s, or the
/// leaf's `encryption_key` on a leaf with no `KeyPackage`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Keys {
    signature: [u8; crate::keypackage_attestation::LEAF_SIGNATURE_KEY_SIZE],
    encryption: [u8; crate::keypackage_attestation::HPKE_PUBLIC_KEY_SIZE],
    init: [u8; crate::keypackage_attestation::HPKE_PUBLIC_KEY_SIZE],
}

impl Keys {
    fn of(leaf: &LeafNode, key_package: Option<&KeyPackage>) -> TestResult<Self> {
        let encryption = leaf_encryption_key(leaf.encryption_key())?;
        Ok(Self {
            signature: <[u8; crate::keypackage_attestation::LEAF_SIGNATURE_KEY_SIZE]>::try_from(
                leaf.signature_key().as_slice(),
            )?,
            encryption,
            init: match key_package {
                Some(key_package) => {
                    <[u8; crate::keypackage_attestation::HPKE_PUBLIC_KEY_SIZE]>::try_from(
                        key_package.hpke_init_key().as_slice(),
                    )?
                }
                None => encryption,
            },
        })
    }
}

/// The index of the draw from which the HPKE key pair whose public key is
/// `public` derives.
fn draw_of(draws: &[Vec<u8>], public: &[u8]) -> TestResult<usize> {
    let crypto = ScpMlsCrypto;
    draws
        .iter()
        .position(|draw| {
            crypto
                .derive_hpke_keypair(SCP_CIPHERSUITE.hpke_config(), draw)
                .is_ok_and(|pair| pair.public.as_slice() == public)
        })
        .ok_or_else(|| "no draw derives the key".into())
}

/// Why a [`Tape`] refused a draw.
#[derive(Debug, thiserror::Error)]
#[error("forge tape: {0}")]
pub(super) struct TapeError(&'static str);

/// The random source of a forge: pass 1 draws from the operating system and
/// records; pass 2 replays the recorded draws in order.
struct Tape {
    replay: Option<Vec<Vec<u8>>>,
    drawn: Mutex<Vec<Vec<u8>>>,
}

impl Tape {
    const fn recording() -> Self {
        Self {
            replay: None,
            drawn: Mutex::new(Vec::new()),
        }
    }

    const fn replaying(draws: Vec<Vec<u8>>) -> Self {
        Self {
            replay: Some(draws),
            drawn: Mutex::new(Vec::new()),
        }
    }

    fn into_draws(self) -> Result<Vec<Vec<u8>>, TapeError> {
        self.drawn.into_inner().map_err(|_| TapeError("poisoned"))
    }

    fn draw(&self, len: usize) -> Result<Vec<u8>, TapeError> {
        let poisoned = |_| TapeError("poisoned");
        let index = self.drawn.lock().map_err(poisoned)?.len();
        let out = if let Some(replay) = &self.replay {
            replay
                .get(index)
                .filter(|draw| draw.len() == len)
                .cloned()
                .ok_or(TapeError("the replay diverged from the recording"))?
        } else {
            let mut fresh = vec![0; len];
            getrandom::getrandom(&mut fresh).map_err(|_| TapeError("os random"))?;
            fresh
        };
        self.drawn.lock().map_err(poisoned)?.push(out.clone());
        Ok(out)
    }
}

impl OpenMlsRand for Tape {
    type Error = TapeError;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        <[u8; N]>::try_from(self.draw(N)?.as_slice()).map_err(|_| TapeError("length"))
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        self.draw(len)
    }
}

/// The provider of one forge build.
struct TapeProvider<'a> {
    crypto: &'a ScpMlsCrypto,
    rand: &'a Tape,
    storage: &'a InMemoryMlsStorage,
}

impl OpenMlsProvider for TapeProvider<'_> {
    type CryptoProvider = ScpMlsCrypto;
    type RandProvider = Tape;
    type StorageProvider = InMemoryMlsStorage;

    fn storage(&self) -> &Self::StorageProvider {
        self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        self.rand
    }
}
