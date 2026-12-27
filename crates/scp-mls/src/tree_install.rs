//! A member that installs a tree it did not build (`09-security-model.md`
//! §9.7.1, "Verification (MUST): a member that installs a tree it did not
//! build", and "A refusing installer").
//!
//! The installer runs, on the group a Welcome or a move export gave it:
//!
//! 1. the key-state-free checks ([`check_leaf_key_state_free`]) on every
//!    occupied leaf other than its own, which read no key state and no
//!    clock, before any standing is computed;
//! 2. [`KeyPositions::install`] on the baseline's recorded positions, with
//!    the tree, the epoch and the `key_positions_hash` read from the group
//!    itself, the chains fetched from nodes and the group state's
//!    Contested branch frames;
//! 3. [`install_leaf_map`], which writes the epoch's leaf map at each
//!    leaf's standing under the installed positions.
//!
//! A refusal consumes the group, so the Welcome's group state cannot
//! outlive it. A first-time joiner's refusal carries its one message, a
//! Remove proposal for its own leaf, built before the group is dropped.

use openmls::prelude::{LeafNode, LeafNodeIndex, MlsMessageOut};
use scp_event_log::payload::KeyPositionRecordedPayload;
use scp_protocol::context::key_positions::{
    ContestedBranches, EpochTree, InstallOutcome, InstallRefusal, KeyPositions, PositionBasis,
    PositionInstall, RecordedPositions,
};
use scp_protocol::node::chain_fetch::{FetchedChains, HeldTip};

use crate::context_extension::extract_context_params;
use crate::error::MlsError;
use crate::group::ScpMlsGroup;
use crate::leaf_checks::{LeafCheckError, check_leaf_key_state_free};
use crate::leaf_map_store::{LeafMapError, attested_leaves, epoch_tree, install_leaf_map};

/// The inputs of [`install_tree`] other than the group, one variant per way
/// the installer came to hold the group.
///
/// The variant decides what the positions are compared with and what a
/// refusal sends (§9.7.1 item 1, and "A refusing installer"). Every Welcome variant carries `rebuilt`, the positions the joiner rebuilt
/// from its join bundle's log, so no Welcome install skips the comparison
/// against the log. Only [`Self::Loaded`], whose installer already held the
/// positions, carries none. A Welcome install without them does not build:
///
/// ```compile_fail,E0063
/// use scp_mls::tree_install::TreeInstall;
/// use scp_protocol::context::key_positions::{ContestedBranches, RecordedPositions};
/// use scp_protocol::node::chain_fetch::FetchedChains;
///
/// fn welcome<'a>(
///     recorded: &'a RecordedPositions,
///     fetched: &'a FetchedChains,
///     contested: &'a ContestedBranches,
/// ) -> TreeInstall<'a> {
///     TreeInstall::FirstTime {
///         recorded,
///         fetched,
///         contested,
///         ttl_ended: false,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy)]
pub enum TreeInstall<'a> {
    /// A first-time joiner, whose Add finalized: its refusal submits one
    /// Remove proposal for its own leaf.
    FirstTime {
        /// The baseline's recorded positions, decoded.
        recorded: &'a RecordedPositions,
        /// The positions rebuilt from the join bundle's checkpoint snapshot
        /// and the leaves after it ([`PositionBasis::Rebuilt`]).
        rebuilt: &'a [KeyPositionRecordedPayload],
        /// The chains fetched from nodes through the tips [`held_tips`]
        /// named.
        fetched: &'a FetchedChains,
        /// The join bundle's `contested_branches` (`05-contexts.md`
        /// §5.12.3.1).
        contested: &'a ContestedBranches,
        /// Whether the Welcome's blob TTL has ended, after which an
        /// unfetched held chain refuses the install.
        ttl_ended: bool,
    },
    /// A member re-added after a group state reset: its refusal discards the
    /// Welcome and sends nothing.
    ResetReAdd {
        /// The baseline's recorded positions, decoded.
        recorded: &'a RecordedPositions,
        /// The positions rebuilt from the join bundle's log.
        rebuilt: &'a [KeyPositionRecordedPayload],
        /// The chains fetched from nodes.
        fetched: &'a FetchedChains,
        /// The join bundle's `contested_branches`.
        contested: &'a ContestedBranches,
        /// Whether the Welcome's blob TTL has ended.
        ttl_ended: bool,
    },
    /// A member fast-forwarding through a Welcome: its refusal discards the
    /// Welcome and sends nothing.
    FastForward {
        /// The baseline's recorded positions, decoded.
        recorded: &'a RecordedPositions,
        /// The positions rebuilt from the join bundle's log.
        rebuilt: &'a [KeyPositionRecordedPayload],
        /// The chains fetched from nodes.
        fetched: &'a FetchedChains,
        /// The join bundle's `contested_branches`.
        contested: &'a ContestedBranches,
        /// Whether the Welcome's blob TTL has ended.
        ttl_ended: bool,
    },
    /// A re-seated device: its refusal discards the Welcome and sends
    /// nothing.
    ReSeated {
        /// The baseline's recorded positions, decoded.
        recorded: &'a RecordedPositions,
        /// The positions rebuilt from the join bundle's log.
        rebuilt: &'a [KeyPositionRecordedPayload],
        /// The chains fetched from nodes.
        fetched: &'a FetchedChains,
        /// The join bundle's `contested_branches`.
        contested: &'a ContestedBranches,
        /// Whether the Welcome's blob TTL has ended.
        ttl_ended: bool,
    },
    /// A running context in `Import` mode or a restarted member client,
    /// which takes `key_positions` from the state it loads
    /// ([`PositionBasis::Loaded`]): its refusal installs nothing, starts
    /// nothing and sends nothing.
    Loaded {
        /// The recorded positions of the state it loads, decoded.
        recorded: &'a RecordedPositions,
        /// The chains fetched from nodes.
        fetched: &'a FetchedChains,
        /// The Contested branch frames of the state it loads.
        contested: &'a ContestedBranches,
        /// Whether the blob TTL has ended.
        ttl_ended: bool,
    },
}

/// The fields every [`TreeInstall`] variant shares, with what the variant
/// decides: the comparison basis and whether a refusal sends a self-Remove.
struct Parts<'a> {
    recorded: &'a RecordedPositions,
    basis: PositionBasis<'a>,
    fetched: &'a FetchedChains,
    contested: &'a ContestedBranches,
    ttl_ended: bool,
    removes_self: bool,
}

impl<'a> TreeInstall<'a> {
    /// The shared fields, the basis and the refusal's message.
    const fn parts(&self) -> Parts<'a> {
        match *self {
            Self::FirstTime {
                recorded,
                rebuilt,
                fetched,
                contested,
                ttl_ended,
            } => Parts {
                recorded,
                basis: PositionBasis::Rebuilt(rebuilt),
                fetched,
                contested,
                ttl_ended,
                removes_self: true,
            },
            Self::ResetReAdd {
                recorded,
                rebuilt,
                fetched,
                contested,
                ttl_ended,
            }
            | Self::FastForward {
                recorded,
                rebuilt,
                fetched,
                contested,
                ttl_ended,
            }
            | Self::ReSeated {
                recorded,
                rebuilt,
                fetched,
                contested,
                ttl_ended,
            } => Parts {
                recorded,
                basis: PositionBasis::Rebuilt(rebuilt),
                fetched,
                contested,
                ttl_ended,
                removes_self: false,
            },
            Self::Loaded {
                recorded,
                fetched,
                contested,
                ttl_ended,
            } => Parts {
                recorded,
                basis: PositionBasis::Loaded,
                fetched,
                contested,
                ttl_ended,
                removes_self: false,
            },
        }
    }
}

/// What [`install_tree`] did with a group it did not refuse.
pub enum TreeInstallOutcome {
    /// The positions installed and the epoch's leaf map was written.
    Installed {
        /// The group, holding the epoch's leaf map.
        group: ScpMlsGroup,
        /// The installed positions.
        positions: KeyPositions,
    },
    /// A held chain is not yet fetched while the TTL runs. The group is
    /// unchanged; the installer fetches again and calls again.
    Waiting {
        /// The group, unchanged.
        group: ScpMlsGroup,
        /// Each identifier with a held chain not yet fetched, ascending.
        identifiers: Vec<scp_did::Identifier>,
    },
}

/// Prints the outcome and its positions or identifiers, never the group,
/// whose state holds the epoch's secrets.
impl std::fmt::Debug for TreeInstallOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Installed { positions, .. } => f
                .debug_struct("Installed")
                .field("positions", positions)
                .finish_non_exhaustive(),
            Self::Waiting { identifiers, .. } => f
                .debug_struct("Waiting")
                .field("identifiers", identifiers)
                .finish_non_exhaustive(),
        }
    }
}

/// Why a tree install was refused. Each variant names the identifier or
/// leaf that failed.
#[derive(Debug, thiserror::Error)]
pub enum TreeInstallError {
    /// The recorded positions were refused (§9.7.1 items 1 and 2).
    #[error("key positions: {0}")]
    Positions(InstallRefusal),
    /// A leaf other than the installer's own fails a key-state-free check.
    #[error("leaf {leaf_index}: {error}")]
    LeafCheck {
        /// The leaf's index.
        leaf_index: u32,
        /// The check that failed.
        error: LeafCheckError,
    },
    /// The tree, its context leaf or the group context does not give the
    /// positions a tree to install in, or the leaf map was not written.
    #[error("leaf map: {0}")]
    LeafMap(LeafMapError),
}

impl TreeInstallError {
    /// The bridge error code every binding and the browser client report:
    /// `SCP-CRYPTO-4075` for every variant, read from
    /// [`scp_protocol::error_codes`]. The match is exhaustive with no
    /// wildcard arm, so a new variant does not compile until it gets a code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Positions(refusal) => scp_protocol::error_codes::install_refusal_code(refusal),
            Self::LeafCheck { .. } | Self::LeafMap(_) => scp_protocol::error_codes::CRYPTO_4075,
        }
    }
}

/// A refused install: the error, and for a first-time joiner its one
/// message, the Remove proposal for its own leaf, or why that proposal was
/// not built. The group is dropped.
#[derive(Debug)]
pub struct TreeInstallRefusal {
    /// Why the install was refused.
    pub error: TreeInstallError,
    /// The first-time joiner's self-Remove proposal; `None` for every other
    /// [`TreeInstall`] variant.
    pub self_remove: Option<Result<MlsMessageOut, MlsError>>,
}

impl From<TreeInstallRefusal> for MlsError {
    fn from(refusal: TreeInstallRefusal) -> Self {
        Self::TreeInstall(refusal.error)
    }
}

/// The tips the installer fetches before [`install_tree`]: those of the
/// positions held in the group's tree in its epoch
/// ([`RecordedPositions::held_tips`]).
///
/// # Errors
///
/// [`TreeInstallError::LeafMap`] when the tree does not hold exactly one
/// `#host` leaf or a leaf's attestation does not decode, and
/// [`TreeInstallError::Positions`] when a Contested position's frames do
/// not give a fork point.
pub fn held_tips(
    group: &ScpMlsGroup,
    recorded: &RecordedPositions,
    contested: &ContestedBranches,
) -> Result<Vec<HeldTip>, TreeInstallError> {
    let tree = tree_of(group)?;
    let epoch = group.epoch().map_err(leaf_map)?;
    recorded
        .held_tips(&tree, epoch, contested)
        .map_err(TreeInstallError::Positions)
}

/// Installs the recorded positions and the leaf map in `group`
/// (§9.7.1, "a member that installs a tree it did not build").
///
/// # Errors
///
/// A boxed [`TreeInstallRefusal`] holding the first check that failed, in
/// the order of the module documentation; the group is dropped, and a
/// first-time joiner's refusal carries its self-Remove proposal. The
/// refusal is boxed because it carries the encoded proposal.
pub fn install_tree(
    mut group: ScpMlsGroup,
    input: TreeInstall<'_>,
) -> Result<TreeInstallOutcome, Box<TreeInstallRefusal>> {
    let parts = input.parts();
    match install(&mut group, &parts) {
        Ok(InstallOutcome::Installed(positions)) => {
            Ok(TreeInstallOutcome::Installed { group, positions })
        }
        Ok(InstallOutcome::Waiting(identifiers)) => {
            Ok(TreeInstallOutcome::Waiting { group, identifiers })
        }
        Err(error) => {
            let self_remove = parts.removes_self.then(|| self_remove(&mut group));
            drop(group);
            Err(Box::new(TreeInstallRefusal { error, self_remove }))
        }
    }
}

/// The install itself; the leaf map is written only for installed
/// positions.
fn install(group: &mut ScpMlsGroup, input: &Parts<'_>) -> Result<InstallOutcome, TreeInstallError> {
    check_leaves(group)?;
    let tree = tree_of(group)?;
    let inner = group.inner().map_err(leaf_map)?;
    let committed_hash = extract_context_params(inner.extensions())
        .map_err(leaf_map)?
        .ok_or(TreeInstallError::LeafMap(LeafMapError::NoContextParams))?
        .key_positions_hash;
    let epoch = group.epoch().map_err(leaf_map)?;
    let outcome = KeyPositions::install(PositionInstall {
        recorded: input.recorded,
        basis: input.basis,
        committed_hash,
        group_info_epoch: epoch,
        tree: &tree,
        fetched: input.fetched,
        contested: input.contested,
        ttl_ended: input.ttl_ended,
    })
    .map_err(TreeInstallError::Positions)?;
    if let InstallOutcome::Installed(positions) = &outcome {
        install_leaf_map(group, positions).map_err(TreeInstallError::LeafMap)?;
    }
    Ok(outcome)
}

/// Runs [`check_leaf_key_state_free`] on every occupied leaf of `group`'s
/// tree other than its own.
fn check_leaves(group: &ScpMlsGroup) -> Result<(), TreeInstallError> {
    let inner = group.inner().map_err(leaf_map)?;
    let mut leaves = Vec::new();
    for member in inner.members() {
        let leaf_index = member.index.u32();
        let leaf = inner
            .public_group()
            .leaf(LeafNodeIndex::new(leaf_index))
            .ok_or(TreeInstallError::LeafMap(LeafMapError::LeafNotAttested {
                leaf_index,
            }))?;
        leaves.push((leaf_index, leaf));
    }
    check_other_leaves(inner.own_leaf_index().u32(), leaves)
}

/// Runs [`check_leaf_key_state_free`] on each of `leaves` but the one at
/// `own`, in the order given, and refuses at the first that fails.
pub(crate) fn check_other_leaves<'a>(
    own: u32,
    leaves: impl IntoIterator<Item = (u32, &'a LeafNode)>,
) -> Result<(), TreeInstallError> {
    for (leaf_index, leaf) in leaves {
        if leaf_index == own {
            continue;
        }
        check_leaf_key_state_free(leaf)
            .map_err(|error| TreeInstallError::LeafCheck { leaf_index, error })?;
    }
    Ok(())
}

/// The tree the key positions read from `group`'s current tree.
fn tree_of(group: &ScpMlsGroup) -> Result<EpochTree, TreeInstallError> {
    let leaves = attested_leaves(group).map_err(TreeInstallError::LeafMap)?;
    epoch_tree(&leaves).map_err(TreeInstallError::LeafMap)
}

/// The first-time joiner's one message: a Remove proposal for its own leaf,
/// signed by its leaf signer.
fn self_remove(group: &mut ScpMlsGroup) -> Result<MlsMessageOut, MlsError> {
    let signer = group.signer.as_ref().ok_or(MlsError::GroupDestroyed)?;
    let inner = group.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
    inner
        .leave_group(&group.provider, signer)
        .map_err(|e| MlsError::RemoveMemberFailed(format!("self-Remove proposal: {e}")))
}

fn leaf_map(error: MlsError) -> TreeInstallError {
    TreeInstallError::LeafMap(LeafMapError::from(error))
}
