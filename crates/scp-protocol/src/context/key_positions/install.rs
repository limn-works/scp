//! The tree installer's key positions (`09-security-model.md` §9.7.1,
//! "Verification (MUST): a member that installs a tree it did not build",
//! items 1 and 2).
//!
//! A member that installs a tree it did not build takes the recorded
//! positions from its baseline (a Welcome joiner) or from the state it
//! loads (a running context in `Import` mode, a restarted member client),
//! as [`RecordedPositions`], decoded from the RFC 8785 `positions` form of
//! `05-contexts.md` §5.13.3 rule 17. [`KeyPositions::install`] then checks,
//! in this order, the `0xFF02` extension's `key_positions_hash`, the
//! positions a Welcome joiner rebuilt from its join bundle, the structure
//! of every position, and every held position's chain: Linear chains from
//! the bytes nodes served ([`FetchedChains`], which
//! [`crate::node::chain_fetch`] keeps), Contested positions from the shared
//! chain through the fork point that nodes served and the branch frames
//! the group state carries ([`ContestedBranches`]), which it ranks under
//! §9.7.4.2 R6. It returns the joiner's [`KeyPositions`] with the chain
//! bytes of every held position, or the identities whose chains are still
//! unserved while the Welcome's blob TTL runs.
//!
//! It reads no clock, no node and no resolver: the caller passes whether
//! the TTL ended, and the bytes it fetched.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::Arc;

use scp_did::Identifier;
use scp_event_log::payload::{HeadPair, Heads, KeyPositionRecordedPayload, Staging};
use scp_kel::ValidatedChain;
use serde_json::Value;

use super::apply::rank;
use super::branches::ContestedBranches;
use super::{Entry, EpochTree, KeyPosition, KeyPositions, RecoveredAt, Reseat, held};
use crate::node::chain_fetch::{FetchedChains, HeldTip, TipFetch};
use crate::node::key_events::decode_key_event_frame;

/// The most heads, and the most `presented` tips, a position holds
/// (`MAX_RETAINED_SUFFIXES`, §9.18.17).
const MAX_TIPS: usize = scp_event_log::payload::MAX_KEY_POSITION_PAIRS;

/// The field of a recorded position whose structure is wrong (§9.7.1 item
/// 2, "Structure").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionField {
    /// `heads` is empty, holds more than `MAX_RETAINED_SUFFIXES` pairs, or is
    /// not in strictly ascending digest order.
    Heads,
    /// `presented` holds more than `MAX_RETAINED_SUFFIXES` pairs, or is not
    /// in strictly ascending digest order.
    Presented,
    /// `contested_since` is absent with two or more heads, present with one,
    /// or later than the `GroupInfo`'s epoch.
    ContestedSince,
    /// `staged_by` is present without `pending_since`, or absent with it.
    Staging,
    /// `recovered_at` breaks its rule: for a Linear position, it is not
    /// present exactly when the head chain holds a `RootRecovery`, does not
    /// name the latest one, or is later than the `GroupInfo`'s epoch; for a
    /// Contested position, it names no event on a kept chain, or is later
    /// than the `GroupInfo`'s epoch.
    RecoveredAt,
}

/// Why an installer refuses the recorded positions: the typed error of
/// §9.7.1, naming the identity where one is at fault.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InstallRefusal {
    /// The bytes are not the RFC 8785 `positions` form of `05-contexts.md`
    /// §5.13.3 rule 17: not an array of eight-element positions in ascending
    /// identifier order with one position per identifier, an integer above
    /// 2^53 − 1, or a value of the wrong kind.
    #[error("the recorded key positions are not the RFC 8785 positions form")]
    Decode,
    /// The hash of the recorded positions is not the committed `0xFF02`
    /// extension's `key_positions_hash` (§5.13.3 rule 17).
    #[error("the recorded key positions do not hash to the committed key_positions_hash")]
    HashMismatch,
    /// The recorded positions differ from those the Welcome joiner rebuilt
    /// from its join bundle in the identifiers present or in one of the six
    /// fields a `KeyPositionRecorded` leaf records (`05-contexts.md`
    /// §5.16.6, "Join bundle").
    #[error("the recorded position of {identifier} differs from the rebuilt one")]
    RebuiltDisagrees {
        /// The identity whose position differs or is present on one side
        /// only.
        identifier: Identifier,
    },
    /// The Welcome's blob TTL ended and no node served the chain of a held
    /// position by its recorded digest (§9.7.1 item 2, "Waiting and
    /// refusal").
    #[error("no node served the chain of {identifier}'s held position")]
    ChainUnfetchable {
        /// The identity.
        identifier: Identifier,
    },
    /// The Welcome's blob TTL ended and every node that served the chain of
    /// a held position served one that fails §9.7.4.2's check order.
    #[error("the chain served for {identifier} fails the check order")]
    ChainInvalid {
        /// The identity.
        identifier: Identifier,
    },
    /// The verified heads of a Contested position do not tie under R6: one
    /// head beats another (§9.7.1 item 2, "Chains and ranking").
    #[error("the heads of {identifier} do not reproduce the recorded ranking")]
    RankingNotReproduced {
        /// The identity.
        identifier: Identifier,
    },
    /// A recorded field breaks §9.7.1 item 2's "Structure" rule.
    #[error("the recorded position of {identifier} has a bad {field:?}")]
    Structure {
        /// The identity.
        identifier: Identifier,
        /// The field.
        field: PositionField,
    },
    /// A held Contested position has no branch frames in the group state
    /// (§9.7.1 item 2, "Contested positions").
    #[error("the group state carries no branch frames for {identifier}")]
    ContestedFramesMissing {
        /// The identity.
        identifier: Identifier,
    },
    /// The group state's branch frames for an identity do not verify: a
    /// frame does not decode or names another identity, an event fails
    /// §9.7.4.2's check order against the chain before it, or the frames
    /// are for a position that is not Contested.
    #[error("the branch frames for {identifier} do not verify")]
    ContestedFramesInvalid {
        /// The identity.
        identifier: Identifier,
    },
    /// The branches of a Contested position do not start after one fork
    /// point.
    #[error("the branches of {identifier} name different fork points")]
    ForkPointMismatch {
        /// The identity.
        identifier: Identifier,
    },
    /// A branch of a Contested position ends at no recorded head or at a
    /// head other than the one at its place in the heads' order (branches
    /// out of order, or two at one head), or a recorded head has no branch.
    #[error("a branch of {identifier} ends at no recorded head")]
    BranchEndsAtNoHead {
        /// The identity.
        identifier: Identifier,
    },
}

/// The positions a member installs, as its baseline or its loaded state
/// records them: the RFC 8785 `positions` form, decoded. No chain bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedPositions {
    positions: KeyPositions,
}

impl RecordedPositions {
    /// Decodes the RFC 8785 `positions` form (`05-contexts.md` §5.13.3,
    /// "Key positions"). The form [`KeyPositions::hash`] hashes, written
    /// back from the decoded positions, must equal `bytes`, so a form with
    /// another order, a repeated identifier or a non-canonical number is
    /// refused.
    ///
    /// # Errors
    ///
    /// [`InstallRefusal::Decode`] when the bytes are not the form, and
    /// [`InstallRefusal::Structure`] for a position whose `heads`,
    /// `presented`, `contested_since` or staging break §9.7.1 item 2's
    /// "Structure" rule.
    pub fn decode(bytes: &[u8]) -> Result<Self, InstallRefusal> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| InstallRefusal::Decode)?;
        let Value::Array(elements) = value else {
            return Err(InstallRefusal::Decode);
        };
        let mut entries = BTreeMap::new();
        for element in &elements {
            let position = decode_position(element)?;
            let key = position.identifier().to_string();
            if entries
                .insert(
                    key,
                    Entry {
                        position,
                        chains: None,
                    },
                )
                .is_some()
            {
                return Err(InstallRefusal::Decode);
            }
        }
        let positions = KeyPositions { entries };
        if positions.canonical_form().as_bytes() != bytes {
            return Err(InstallRefusal::Decode);
        }
        Ok(Self { positions })
    }

    /// `key_positions_hash` of the recorded positions (§5.13.3).
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        self.positions.hash()
    }

    /// Every recorded position, in ascending UTF-8 byte order of the
    /// identifiers' text forms.
    pub fn positions(&self) -> impl Iterator<Item = &KeyPosition> {
        self.positions.positions()
    }

    /// The tips whose chains the installer fetches from nodes, for the
    /// positions held in `epoch`, whose tree is `tree` (§9.7.1 item 2,
    /// "Fetching"): each head and each `presented` tip of a held position,
    /// except that a held Contested position contributes its fork point,
    /// read from `contested`, in place of its heads. No branch digest past
    /// the fork point is a tip, so no branch is fetched from nodes. A
    /// position that is not held contributes nothing.
    ///
    /// # Errors
    ///
    /// [`InstallRefusal::ContestedFramesMissing`] when a held Contested
    /// position has no entry in `contested`;
    /// [`InstallRefusal::ContestedFramesInvalid`] when one of its first
    /// frames does not decode, names another identity or starts at
    /// sequence zero; [`InstallRefusal::ForkPointMismatch`] when its
    /// branches start after different fork points.
    pub fn held_tips(
        &self,
        tree: &EpochTree,
        epoch: u64,
        contested: &ContestedBranches,
    ) -> Result<Vec<HeldTip>, InstallRefusal> {
        let mut tips = Vec::new();
        for position in self.positions() {
            if !held(position, tree, epoch) {
                continue;
            }
            let identifier = *position.identifier();
            let at = |pair: &HeadPair| HeldTip {
                identifier,
                seq: pair.seq,
                event_digest: pair.event_digest,
            };
            match position.heads() {
                Heads::Linear(head) => tips.push(at(head)),
                Heads::Contested { .. } => {
                    let branches = contested
                        .branches(&identifier)
                        .ok_or(InstallRefusal::ContestedFramesMissing { identifier })?;
                    tips.push(fork_point(&identifier, branches)?);
                }
            }
            tips.extend(position.presented().iter().map(at));
        }
        Ok(tips)
    }
}

/// Where the recorded positions are checked against: what decides whether
/// the installer compares them with positions it rebuilt.
#[derive(Debug, Clone, Copy)]
pub enum PositionBasis<'a> {
    /// A Welcome joiner, a re-seated member included: the positions it
    /// rebuilt from its join bundle's checkpoint snapshot and the
    /// `KeyPositionRecorded`, `MemberJoined`, `MemberReset` and `MemberLeft`
    /// leaves after it, one payload per identity (§9.7.1 item 1;
    /// `05-contexts.md` §5.16.6, "Join bundle"). The installer compares the
    /// identifiers present and the six fields each payload records, and
    /// takes `recovered_at` and `reseat` from the recorded positions, which
    /// the committed hash binds.
    Rebuilt(&'a [KeyPositionRecordedPayload]),
    /// A running context in `Import` mode or a restarted member client,
    /// which takes `key_positions` from the state it loads (§9.7.1 item 1).
    Loaded,
}

/// One installer's input to [`KeyPositions::install`].
#[derive(Debug, Clone, Copy)]
pub struct PositionInstall<'a> {
    /// The recorded positions.
    pub recorded: &'a RecordedPositions,
    /// What the recorded positions are compared with.
    pub basis: PositionBasis<'a>,
    /// The `key_positions_hash` of the committed `0xFF02` extension of the
    /// `GroupInfo` the installer verified.
    pub committed_hash: [u8; 32],
    /// The `GroupInfo`'s epoch, the epoch the installer installs.
    pub group_info_epoch: u64,
    /// That epoch's tree.
    pub tree: &'a EpochTree,
    /// The chains nodes served for [`RecordedPositions::held_tips`].
    pub fetched: &'a FetchedChains,
    /// The branch frames the group state carries: a Welcome joiner's join
    /// bundle `contested_branches`, or the state a member loads.
    pub contested: &'a ContestedBranches,
    /// Whether the Welcome's blob TTL has ended. An unserved chain refuses
    /// the install only then.
    pub ttl_ended: bool,
}

/// What [`KeyPositions::install`] gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// The positions to install, with the chain bytes of every held
    /// position.
    Installed(KeyPositions),
    /// The TTL has not ended, and these identities' held chains are not yet
    /// complete: the installer fetches again and retries.
    Waiting(Vec<Identifier>),
}

impl KeyPositions {
    /// Checks the recorded positions and builds them with the chain bytes
    /// of every held position (§9.7.1, "a member that installs a tree it
    /// did not build", items 1 and 2).
    ///
    /// In order: the committed hash; the rebuilt positions, under
    /// [`PositionBasis::Rebuilt`]; the epoch bounds of `contested_since`
    /// and `recovered_at`; the tips whose chains it needs, refusing a
    /// Contested position whose frames are missing or start after
    /// different fork points, and branch frames carried for a position that
    /// is not Contested; whether every needed chain was served, waiting
    /// while the TTL runs and refusing after; then, per held position, its
    /// chains, its `recovered_at`, and for a Contested position its branches
    /// from the frames and their R6 tie.
    ///
    /// # Errors
    ///
    /// The [`InstallRefusal`] of the first check that fails.
    pub fn install(input: PositionInstall<'_>) -> Result<InstallOutcome, InstallRefusal> {
        let recorded = &input.recorded.positions;
        if recorded.hash() != input.committed_hash {
            return Err(InstallRefusal::HashMismatch);
        }
        if let PositionBasis::Rebuilt(rebuilt) = input.basis {
            compare_rebuilt(recorded, rebuilt)?;
        }
        for position in recorded.positions() {
            check_epochs(position, input.group_info_epoch)?;
        }
        for entry in input.contested.entries() {
            let is_contested = recorded
                .position(entry.identifier())
                .is_some_and(|position| matches!(position.heads(), Heads::Contested { .. }));
            if !is_contested {
                return Err(InstallRefusal::ContestedFramesInvalid {
                    identifier: *entry.identifier(),
                });
            }
        }
        let tips = input
            .recorded
            .held_tips(input.tree, input.group_info_epoch, input.contested)?;
        let mut waiting: Vec<Identifier> = Vec::new();
        for tip in &tips {
            let refusal = match input.fetched.get(tip) {
                TipFetch::Complete(_) => continue,
                TipFetch::Missing => InstallRefusal::ChainUnfetchable {
                    identifier: tip.identifier,
                },
                TipFetch::Invalid => InstallRefusal::ChainInvalid {
                    identifier: tip.identifier,
                },
            };
            if input.ttl_ended {
                return Err(refusal);
            }
            if !waiting.contains(&tip.identifier) {
                waiting.push(tip.identifier);
            }
        }
        if !waiting.is_empty() {
            return Ok(InstallOutcome::Waiting(waiting));
        }
        let mut installed = recorded.clone();
        for entry in installed.entries.values_mut() {
            if held(&entry.position, input.tree, input.group_info_epoch) {
                entry.chains = Some(kept_chains(&entry.position, &input)?);
            }
        }
        Ok(InstallOutcome::Installed(installed))
    }
}

/// Refuses `recorded` unless it holds the identifiers `rebuilt` holds, each
/// with the six fields its payload records.
fn compare_rebuilt(
    recorded: &KeyPositions,
    rebuilt: &[KeyPositionRecordedPayload],
) -> Result<(), InstallRefusal> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for payload in rebuilt {
        let identifier = *payload.identifier();
        let disagrees = InstallRefusal::RebuiltDisagrees { identifier };
        if !seen.insert(identifier.to_string()) {
            return Err(disagrees);
        }
        let Some(position) = recorded.position(&identifier) else {
            return Err(disagrees);
        };
        if position.payload().ok().as_ref() != Some(payload) {
            return Err(disagrees);
        }
    }
    if let Some(extra) = recorded
        .entries
        .iter()
        .find(|(key, _)| !seen.contains(*key))
    {
        return Err(InstallRefusal::RebuiltDisagrees {
            identifier: *extra.1.position.identifier(),
        });
    }
    Ok(())
}

/// The epoch bounds of §9.7.1 item 2, "Structure": `contested_since` and
/// `recovered_at`'s epoch are no later than the `GroupInfo`'s epoch.
fn check_epochs(position: &KeyPosition, epoch: u64) -> Result<(), InstallRefusal> {
    let identifier = *position.identifier();
    if position
        .contested_since()
        .is_some_and(|since| since > epoch)
    {
        return Err(InstallRefusal::Structure {
            identifier,
            field: PositionField::ContestedSince,
        });
    }
    if position
        .recovered_at()
        .is_some_and(|recovered| recovered.epoch() > epoch)
    {
        return Err(InstallRefusal::Structure {
            identifier,
            field: PositionField::RecoveredAt,
        });
    }
    Ok(())
}

/// The fork point a Contested position's branches start after: the
/// predecessor of each branch's first event, at the sequence before it.
fn fork_point(
    identifier: &Identifier,
    branches: &[Vec<Vec<u8>>],
) -> Result<HeldTip, InstallRefusal> {
    let invalid = InstallRefusal::ContestedFramesInvalid {
        identifier: *identifier,
    };
    let mut fork: Option<HeldTip> = None;
    for branch in branches {
        let first = branch.first().ok_or_else(|| invalid.clone())?;
        let frame = decode_key_event_frame(first).map_err(|_| invalid.clone())?;
        if frame.identifier() != *identifier {
            return Err(invalid);
        }
        let event = frame.first();
        let seq = event
            .sequence()
            .checked_sub(1)
            .ok_or_else(|| invalid.clone())?;
        let at = HeldTip {
            identifier: *identifier,
            seq,
            event_digest: *event.predecessor(),
        };
        match fork {
            Some(fork) if fork != at => {
                return Err(InstallRefusal::ForkPointMismatch {
                    identifier: *identifier,
                });
            }
            _ => fork = Some(at),
        }
    }
    fork.ok_or(invalid)
}

/// The fetched chain through `tip`, which [`KeyPositions::install`] checked
/// is complete.
fn fetched(
    input: &PositionInstall<'_>,
    tip: HeldTip,
) -> Result<Arc<ValidatedChain>, InstallRefusal> {
    match input.fetched.get(&tip) {
        TipFetch::Complete(chain) => Ok(chain),
        TipFetch::Missing => Err(InstallRefusal::ChainUnfetchable {
            identifier: tip.identifier,
        }),
        TipFetch::Invalid => Err(InstallRefusal::ChainInvalid {
            identifier: tip.identifier,
        }),
    }
}

/// The chains a member keeps for the held `position` (§9.7.1, "Bytes
/// follow the held set"): through each `presented` tip when `presented` is
/// non-empty, and through each head otherwise, in the tips' order. Checks
/// `recovered_at` against the head chains, and a Contested position's
/// branches against its heads.
fn kept_chains(
    position: &KeyPosition,
    input: &PositionInstall<'_>,
) -> Result<Vec<Arc<ValidatedChain>>, InstallRefusal> {
    let identifier = *position.identifier();
    let head_chains = match position.heads() {
        Heads::Linear(head) => {
            let chain = fetched(input, tip_of(identifier, head))?;
            check_linear_recovery(position, &chain)?;
            vec![chain]
        }
        Heads::Contested { heads, .. } => {
            let chains = contested_chains(position, heads, input)?;
            check_contested_recovery(position, &chains)?;
            chains
        }
    };
    if position.presented().is_empty() {
        return Ok(head_chains);
    }
    position
        .presented()
        .iter()
        .map(|pair| fetched(input, tip_of(identifier, pair)))
        .collect()
}

/// The tip `pair` names for `identifier`.
const fn tip_of(identifier: Identifier, pair: &HeadPair) -> HeldTip {
    HeldTip {
        identifier,
        seq: pair.seq,
        event_digest: pair.event_digest,
    }
}

/// `recovered_at` of a Linear position names the latest `RootRecovery` on
/// its head chain, and is absent exactly when that chain holds none.
fn check_linear_recovery(
    position: &KeyPosition,
    chain: &ValidatedChain,
) -> Result<(), InstallRefusal> {
    let names = |recovered: RecoveredAt| (recovered.seq(), recovered.event_digest());
    let latest = chain
        .latest_root_recovery_at()
        .map(|recovery| (recovery.sequence, recovery.digest));
    if position.recovered_at().map(names) != latest {
        return Err(InstallRefusal::Structure {
            identifier: *position.identifier(),
            field: PositionField::RecoveredAt,
        });
    }
    Ok(())
}

/// `recovered_at` of a Contested position, where present, names an event
/// on a kept chain.
fn check_contested_recovery(
    position: &KeyPosition,
    chains: &[Arc<ValidatedChain>],
) -> Result<(), InstallRefusal> {
    let Some(recovered) = position.recovered_at() else {
        return Ok(());
    };
    if chains
        .iter()
        .any(|chain| chain.digest_at(recovered.seq()) == Some(recovered.event_digest()))
    {
        return Ok(());
    }
    Err(InstallRefusal::Structure {
        identifier: *position.identifier(),
        field: PositionField::RecoveredAt,
    })
}

/// A Contested position's head chains, in the heads' order: the fetched
/// chain through the fork point, extended by each branch's frames, each
/// ending at a distinct recorded head, every head reached, and the heads
/// tied under R6 (§9.7.1 item 2, "Contested positions").
fn contested_chains(
    position: &KeyPosition,
    heads: &[HeadPair],
    input: &PositionInstall<'_>,
) -> Result<Vec<Arc<ValidatedChain>>, InstallRefusal> {
    let identifier = *position.identifier();
    let branches = input
        .contested
        .branches(&identifier)
        .ok_or(InstallRefusal::ContestedFramesMissing { identifier })?;
    let prefix = fetched(input, fork_point(&identifier, branches)?)?;
    let mut by_head: Vec<Option<Arc<ValidatedChain>>> = vec![None; heads.len()];
    for (at, branch) in branches.iter().enumerate() {
        let chain = extend_branch(&identifier, ValidatedChain::clone(&prefix), branch)?;
        let reached = heads.iter().position(|head| {
            head.seq == chain.head_sequence() && head.event_digest == chain.head_digest()
        });
        // The field carries a position's branches in its heads' order
        // (§5.12.3.1), so branch `i` reaches head `i`; a branch that reaches
        // another head is out of order, whoever built the field.
        let slot = reached
            .filter(|index| *index == at)
            .and_then(|index| by_head.get_mut(index))
            .ok_or(InstallRefusal::BranchEndsAtNoHead { identifier })?;
        *slot = Some(Arc::new(chain));
    }
    let chains: Vec<Arc<ValidatedChain>> = by_head
        .into_iter()
        .collect::<Option<_>>()
        .ok_or(InstallRefusal::BranchEndsAtNoHead { identifier })?;
    let ranked =
        rank(chains.clone()).map_err(|_| InstallRefusal::RankingNotReproduced { identifier })?;
    if ranked.len() != chains.len() {
        return Err(InstallRefusal::RankingNotReproduced { identifier });
    }
    Ok(chains)
}

/// `chain` extended by every event of `frames`, in order, each checked by
/// §9.7.4.2's check order against the state before it.
fn extend_branch(
    identifier: &Identifier,
    chain: ValidatedChain,
    frames: &[Vec<u8>],
) -> Result<ValidatedChain, InstallRefusal> {
    let invalid = || InstallRefusal::ContestedFramesInvalid {
        identifier: *identifier,
    };
    let mut chain = chain;
    for bytes in frames {
        let frame = decode_key_event_frame(bytes).map_err(|_| invalid())?;
        if frame.identifier() != *identifier {
            return Err(invalid());
        }
        for event in frame.events() {
            chain = chain.extend(event.unit()).map_err(|_| invalid())?;
        }
    }
    Ok(chain)
}

/// One element of the positions form: `[identifier, heads,
/// contested_since, presented, pending_since, staged_by, recovered_at,
/// reseat]`.
fn decode_position(element: &Value) -> Result<KeyPosition, InstallRefusal> {
    let [
        identifier,
        heads,
        contested_since,
        presented,
        pending_since,
        staged_by,
        recovered_at,
        reseat,
    ] = array::<8>(element)?;
    let identifier = decode_identifier(identifier)?;
    let structure = |field| InstallRefusal::Structure { identifier, field };
    let heads = pairs(heads)?;
    let since = optional(contested_since, integer)?;
    if heads.is_empty() || heads.len() > MAX_TIPS || !ascending(&heads) {
        return Err(structure(PositionField::Heads));
    }
    let heads = match (<[HeadPair; 1]>::try_from(heads), since) {
        (Ok([head]), None) => Heads::Linear(head),
        (Err(heads), Some(since)) => Heads::Contested { heads, since },
        _ => return Err(structure(PositionField::ContestedSince)),
    };
    let presented = pairs(presented)?;
    if presented.len() > MAX_TIPS || !ascending(&presented) {
        return Err(structure(PositionField::Presented));
    }
    let staging = match (
        optional(pending_since, integer)?,
        optional(staged_by, decode_identifier)?,
    ) {
        (Some(since), Some(by)) => Some(Staging { since, by }),
        (None, None) => None,
        _ => return Err(structure(PositionField::Staging)),
    };
    let recovered_at = optional(recovered_at, decode_recovered_at)?;
    let reseat = optional(reseat, decode_reseat)?;
    let mut position =
        KeyPosition::new(identifier, heads.clone()).map_err(|_| InstallRefusal::Decode)?;
    position
        .write(heads, presented, staging)
        .map_err(|_| InstallRefusal::Decode)?;
    position.set_recovered_at(recovered_at);
    position.set_reseat(reseat);
    Ok(position)
}

/// Whether `pairs` is in strictly ascending byte order of `event_digest`.
fn ascending(pairs: &[HeadPair]) -> bool {
    pairs
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a.event_digest < b.event_digest))
}

/// `value` as an array of exactly `N` elements.
fn array<const N: usize>(value: &Value) -> Result<&[Value; N], InstallRefusal> {
    let Value::Array(items) = value else {
        return Err(InstallRefusal::Decode);
    };
    items
        .as_slice()
        .try_into()
        .map_err(|_| InstallRefusal::Decode)
}

/// `null` as `None`, anything else through `decode`.
fn optional<T>(
    value: &Value,
    decode: impl Fn(&Value) -> Result<T, InstallRefusal>,
) -> Result<Option<T>, InstallRefusal> {
    if value.is_null() {
        Ok(None)
    } else {
        decode(value).map(Some)
    }
}

/// A non-negative integer. The canonical re-encoding of
/// [`RecordedPositions::decode`] refuses one above 2^53 − 1 through the
/// position's own write.
fn integer(value: &Value) -> Result<u64, InstallRefusal> {
    value.as_u64().ok_or(InstallRefusal::Decode)
}

/// An identifier's text form (`03-identity.md` §3.1).
fn decode_identifier(value: &Value) -> Result<Identifier, InstallRefusal> {
    let text = value.as_str().ok_or(InstallRefusal::Decode)?;
    Identifier::from_str(text).map_err(|_| InstallRefusal::Decode)
}

/// A digest in lowercase hex.
fn digest(value: &Value) -> Result<[u8; 32], InstallRefusal> {
    let text = value.as_str().ok_or(InstallRefusal::Decode)?;
    let mut out = [0_u8; 32];
    hex::decode_to_slice(text, &mut out).map_err(|_| InstallRefusal::Decode)?;
    Ok(out)
}

/// `[[seq, event_digest_hex], …]`.
fn pairs(value: &Value) -> Result<Vec<HeadPair>, InstallRefusal> {
    let Value::Array(items) = value else {
        return Err(InstallRefusal::Decode);
    };
    items
        .iter()
        .map(|item| {
            let [seq, event_digest] = array::<2>(item)?;
            Ok(HeadPair {
                seq: integer(seq)?,
                event_digest: digest(event_digest)?,
            })
        })
        .collect()
}

/// `[epoch, seq, event_digest_hex]`.
fn decode_recovered_at(value: &Value) -> Result<RecoveredAt, InstallRefusal> {
    let [epoch, seq, event_digest] = array::<3>(value)?;
    RecoveredAt::new(integer(epoch)?, integer(seq)?, digest(event_digest)?)
        .map_err(|_| InstallRefusal::Decode)
}

/// `[request_seq, count, open, leaf_index]`.
fn decode_reseat(value: &Value) -> Result<Reseat, InstallRefusal> {
    let [request_seq, count, open, leaf_index] = array::<4>(value)?;
    let open = open.as_bool().ok_or(InstallRefusal::Decode)?;
    let leaf_index = optional(leaf_index, |value| {
        u32::try_from(integer(value)?).map_err(|_| InstallRefusal::Decode)
    })?;
    Reseat::new(integer(request_seq)?, integer(count)?, open, leaf_index)
        .map_err(|_| InstallRefusal::Decode)
}
