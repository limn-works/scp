//! How a Commit's `KeyHistoryAdvance`s move key positions
//! (`09-security-model.md` §9.7.1, "A position moves only by a committed
//! `KeyHistoryAdvance`"): Inception, Re-presentation, Attach (Extend and
//! Divergence), ranking under §9.7.4.2 R6, Re-attach, status, staging and the
//! pending cap.

use std::sync::Arc;

use scp_did::Identifier;
use scp_event_log::payload::{HeadPair, Heads, Staging};
use scp_kel::{
    CheckStep, EntryVerdict, InceptionRefusal, ResolveError, SetResolution, ValidatedChain,
    resolve_set, validate_entry,
};

use super::classes::check_key_position_class;
use super::error::{IntegerField, UnsafeField};
use super::tree::Sender;
use super::{
    AppliedKeyPositions, Entry, EpochTree, KeyAdvanceError, KeyHistoryAdvance, KeyPosition,
    KeyPositionCommit, KeyPositions, MAX_KEY_ADVANCE_BYTES_PER_COMMIT, MAX_KEY_ADVANCES_PER_COMMIT,
    MAX_PENDING_POSITIONS, RecoveredAt, held, pending,
};
use crate::context::roles::Capability;
use crate::jcs::SafeInteger;
use crate::node::key_events::{FrameEvent, KeyEventFrame};

/// `MAX_RETAINED_SUFFIXES` (§9.18.17): the most heads, and the most
/// `presented` tips, a position holds.
const MAX_TIPS: usize = scp_event_log::payload::MAX_KEY_POSITION_PAIRS;

/// The two epochs a Commit names: the status rule writes the sending epoch,
/// and `recovered_at` the created one.
#[derive(Debug, Clone, Copy)]
pub(super) struct Epochs {
    pub(super) sending: u64,
    pub(super) created: SafeInteger,
}

/// What every advance of one Commit is checked against.
struct CommitView<'c> {
    epochs: Epochs,
    committer: Identifier,
    tree: &'c EpochTree,
    /// The positions before the Commit's first advance, which the status
    /// rule reads ("the position held at most one before the Commit").
    before: &'c KeyPositions,
}

impl KeyPositions {
    /// Applies one Commit's `KeyHistoryAdvance`s in proposal order, each
    /// against the position the advances before it left (§9.7.1). `self` is
    /// unchanged, so a refused Commit leaves nothing behind. SCP-406 runs it
    /// for every Commit, one with no advance included, and merges the result
    /// with [`AppliedKeyPositions::merge`].
    ///
    /// In order, it refuses a created epoch above 2^53 − 1, resolves the
    /// committer from the sending-epoch tree by the sender leaf index, runs
    /// the key-position class check, checks the advance count and byte
    /// total before any body is decoded, applies each advance, and, when an
    /// advance staged a position, checks the committer's pending cap after
    /// the last. The committer's `member:invite` grant
    /// is read from `governance`, suspension included.
    ///
    /// # Errors
    ///
    /// The [`KeyAdvanceError`] of the first rule the Commit breaks.
    pub fn apply_commit<'a>(
        &self,
        commit: KeyPositionCommit<'a>,
    ) -> Result<AppliedKeyPositions<'a>, KeyAdvanceError> {
        let created = commit
            .sending_epoch
            .checked_add(1)
            .and_then(|created| SafeInteger::new(created).ok())
            .ok_or_else(|| KeyAdvanceError::UnsafeInteger {
                field: IntegerField::CreatedEpoch,
                value: commit.sending_epoch.saturating_add(1),
            })?;
        let epochs = Epochs {
            sending: commit.sending_epoch,
            created,
        };
        let committer = match commit.tree.sender(commit.sender_leaf_index) {
            None => {
                return Err(KeyAdvanceError::NoSender {
                    leaf_index: commit.sender_leaf_index,
                });
            }
            Some(Sender::ContextLeaf) if !commit.advances.is_empty() => {
                return Err(KeyAdvanceError::ContextLeafCommitter);
            }
            Some(Sender::ContextLeaf) => None,
            Some(Sender::Member(committer)) => Some(committer),
        };
        check_key_position_class(&commit.contents, commit.advances.len())
            .map_err(KeyAdvanceError::Class)?;
        check_bounds(commit.advances)?;
        let mut next = self.clone();
        let mut order: Vec<Identifier> = Vec::new();
        if let Some(committer) = committer {
            let grants_invite = commit
                .governance
                .holds(&committer.to_string(), &Capability::MemberInvite);
            let view = CommitView {
                epochs,
                committer,
                tree: commit.tree,
                before: self,
            };
            let mut staged = false;
            for (index, body) in commit.advances.iter().enumerate() {
                let advance = KeyHistoryAdvance::decode(body)
                    .map_err(|source| KeyAdvanceError::Decode { index, source })?;
                let identifier = advance.identifier();
                let holds_leaf = commit.tree.holds(&identifier);
                if !holds_leaf && !grants_invite {
                    return Err(KeyAdvanceError::NeedsMemberInvite { identifier });
                }
                staged |= next.advance(&view, advance.frame(), identifier, holds_leaf)?;
                if !order.contains(&identifier) {
                    order.push(identifier);
                }
            }
            if staged {
                next.check_pending_cap(committer, commit.tree, commit.sending_epoch)?;
            }
        }
        let derived_leaves = order
            .iter()
            .filter_map(|identifier| next.position(identifier))
            .map(KeyPosition::payload)
            .collect::<Result<Vec<_>, _>>()
            .map_err(KeyAdvanceError::Payload)?;
        Ok(AppliedKeyPositions {
            positions: next,
            derived_leaves,
            committer,
            advanced: !commit.advances.is_empty(),
            sending_epoch: commit.sending_epoch,
            created_epoch: created,
            tree: commit.tree,
        })
    }

    /// Applies one advance's frame to the position of `identifier`, and
    /// returns whether it staged the position.
    fn advance(
        &mut self,
        view: &CommitView<'_>,
        frame: &KeyEventFrame<'_>,
        identifier: Identifier,
        holds_leaf: bool,
    ) -> Result<bool, KeyAdvanceError> {
        let key = identifier.to_string();
        let before = view.before.position(&identifier);
        let Some(entry) = self.entries.get_mut(&key) else {
            // Inception: the context holds no position for the identifier.
            let chain = incept(identifier, frame)?;
            let mut entry = Entry {
                position: KeyPosition::new(identifier, Heads::Linear(tip(&chain)))?,
                chains: None,
            };
            set_heads(&mut entry, view.epochs, before, vec![Arc::new(chain)], None)?;
            stage(&mut entry.position, view)?;
            self.entries.insert(key, entry);
            return Ok(true);
        };
        if held(&entry.position, view.tree, view.epochs.sending) {
            attach(entry, view, before, frame)?;
            if !holds_leaf {
                stage(&mut entry.position, view)?;
            }
            return Ok(!holds_leaf);
        }
        // Re-presentation: the position exists and is not held. Any earlier
        // `presented` is replaced.
        let chain = incept(identifier, frame)?;
        set_presented(entry, vec![Arc::new(chain)])?;
        stage(&mut entry.position, view)?;
        reattach(entry, view.epochs, before)?;
        Ok(true)
    }

    /// The pending cap of a Commit that stages a position: after its last
    /// advance, more than `MAX_PENDING_POSITIONS` positions pending in the
    /// sending epoch with `committer` as `staged_by` refuse it (§9.7.1,
    /// "Pending cap"). A Commit that stages nothing is never checked, so
    /// another stager's count above the cap refuses none of its Commits. It
    /// reads `pending_since`, `staged_by`, the tree and the epoch, and
    /// nothing else.
    fn check_pending_cap(
        &self,
        committer: Identifier,
        tree: &EpochTree,
        epoch: u64,
    ) -> Result<(), KeyAdvanceError> {
        let count = self
            .entries
            .values()
            .filter(|entry| {
                entry.position.staged_by() == Some(&committer)
                    && pending(&entry.position, tree, epoch)
            })
            .count();
        if count > MAX_PENDING_POSITIONS {
            return Err(KeyAdvanceError::PendingCap {
                staged_by: committer,
                count,
            });
        }
        Ok(())
    }
}

/// The count and byte-total bounds (§9.7.1, "Where advances ride"), checked
/// before any body is decoded, the total with saturating addition.
fn check_bounds(advances: &[&[u8]]) -> Result<(), KeyAdvanceError> {
    if advances.len() > MAX_KEY_ADVANCES_PER_COMMIT {
        return Err(KeyAdvanceError::TooManyAdvances {
            count: advances.len(),
        });
    }
    let total = advances
        .iter()
        .fold(0usize, |total, body| total.saturating_add(body.len()));
    if total > MAX_KEY_ADVANCE_BYTES_PER_COMMIT {
        return Err(KeyAdvanceError::AdvanceBytes { total });
    }
    Ok(())
}

/// The chain an inception frame carries: `s` is 0, the first event is an
/// inception that recomputes to `identifier`, and every event passes
/// §9.7.4.2's check order (§9.7.1, "Inception").
fn incept(
    identifier: Identifier,
    frame: &KeyEventFrame<'_>,
) -> Result<ValidatedChain, KeyAdvanceError> {
    let first = frame.first();
    if first.sequence() != 0 {
        return Err(KeyAdvanceError::NoAttachment {
            identifier,
            seq: first.sequence(),
        });
    }
    let recomputed = first.recomputed_identifier();
    if recomputed != identifier {
        return Err(KeyAdvanceError::IdentifierMismatch {
            identifier,
            recomputed,
        });
    }
    let invalid = |step| KeyAdvanceError::EventInvalid {
        identifier,
        seq: 0,
        step,
    };
    let validation = validate_entry(&identifier, &[first.unit()]);
    let chain = match validation.verdict {
        EntryVerdict::Valid { chains } => chains
            .single()
            .cloned()
            .ok_or_else(|| invalid(CheckStep::InceptionBinding))?,
        EntryVerdict::InceptionInvalid { defect } => {
            return Err(invalid(InceptionRefusal::Invalid(defect).stage()));
        }
        EntryVerdict::NoInception => {
            let step = validation
                .discarded
                .first()
                .map_or(CheckStep::InceptionBinding, scp_kel::Discarded::stage);
            return Err(invalid(step));
        }
    };
    extend(identifier, chain, frame.rest())
}

/// `chain` extended by `events`, each checked by §9.7.4.2's check order,
/// steps 1 to 9, against the state its predecessor leaves. The first
/// failure, a copy-level defect included, refuses the advance.
fn extend<'e, 'u: 'e>(
    identifier: Identifier,
    chain: ValidatedChain,
    events: impl IntoIterator<Item = &'e FrameEvent<'u>>,
) -> Result<ValidatedChain, KeyAdvanceError> {
    events.into_iter().try_fold(chain, |chain, event| {
        chain
            .extend(event.unit())
            .map_err(|(_, discarded)| KeyAdvanceError::EventInvalid {
                identifier,
                seq: event.sequence(),
                step: discarded.stage(),
            })
    })
}

/// The `(seq, event_digest)` pair of `chain`'s head.
fn tip(chain: &ValidatedChain) -> HeadPair {
    HeadPair {
        seq: chain.head_sequence(),
        event_digest: chain.head_digest(),
    }
}

/// Attach (§9.7.1): the position is held, `s` ≥ 1, and some kept chain holds
/// an event at `s − 1` whose digest the first event names as its
/// predecessor. Where `s − 1` is a tip's own `seq` the frame extends that
/// tip; otherwise it diverges, and its first event differs from every kept
/// event at `s` that shares the predecessor.
fn attach(
    entry: &mut Entry,
    view: &CommitView<'_>,
    before: Option<&KeyPosition>,
    frame: &KeyEventFrame<'_>,
) -> Result<(), KeyAdvanceError> {
    let identifier = *entry.position.identifier();
    let first = frame.first();
    let s = first.sequence();
    let Some(predecessor_seq) = s.checked_sub(1) else {
        return Err(KeyAdvanceError::ZeroSequenceOnHeld { identifier });
    };
    let predecessor = *first.predecessor();
    let mut kept = entry
        .chains
        .clone()
        .ok_or(KeyAdvanceError::ChainBytesAbsent { identifier })?;
    let attaches = |chain: &ValidatedChain| chain.digest_at(predecessor_seq) == Some(predecessor);
    if kept
        .iter()
        .any(|chain| attaches(chain) && chain.digest_at(s) == Some(first.digest()))
    {
        return Err(KeyAdvanceError::FirstEventEqualsKept { identifier, seq: s });
    }
    let base = match kept
        .iter()
        .position(|chain| chain.head_sequence() == predecessor_seq && attaches(chain))
    {
        // Extend: that tip is replaced by the frame's last event. Only the
        // extended chain is copied.
        Some(index) => Arc::unwrap_or_clone(kept.remove(index)),
        // Divergence: the frame's last event joins the tip set.
        None => kept
            .iter()
            .find(|chain| attaches(chain))
            .and_then(|chain| chain.prefix(predecessor_seq))
            .ok_or(KeyAdvanceError::NoAttachment { identifier, seq: s })?,
    };
    let advanced = extend(identifier, base, frame.events())?;
    let new_tip = advanced.head_digest();
    kept.push(Arc::new(advanced));
    if entry.position.presented().is_empty() {
        set_heads(entry, view.epochs, before, kept, Some(new_tip))
    } else {
        // `presented` tips are not ranked against each other until they
        // re-attach.
        set_presented(entry, kept)?;
        reattach(entry, view.epochs, before)
    }
}

/// The chains of `chains` R6 leaves unbeaten: the winner alone, or every
/// chain of a tie (§9.7.4.2 R6, R7), in input order.
pub(super) fn rank(
    chains: Vec<Arc<ValidatedChain>>,
) -> Result<Vec<Arc<ValidatedChain>>, ResolveError> {
    let unbeaten: Vec<[u8; 32]> = match resolve_set(&chains)? {
        SetResolution::Winner { head } => vec![head],
        SetResolution::Tie { heads, .. } => heads,
        SetResolution::Empty => Vec::new(),
    };
    let mut ranked: Vec<Arc<ValidatedChain>> = Vec::with_capacity(unbeaten.len());
    for chain in chains {
        let head = chain.head_digest();
        if unbeaten.contains(&head) && !ranked.iter().any(|kept| kept.head_digest() == head) {
            ranked.push(chain);
        }
    }
    Ok(ranked)
}

/// Sorts `chains` by head digest and returns them with their tips: the
/// ascending byte order of `event_digest` §9.7.1 fixes.
fn sorted(mut chains: Vec<Arc<ValidatedChain>>) -> (Vec<HeadPair>, Vec<Arc<ValidatedChain>>) {
    chains.sort_by_key(|chain| chain.head_digest());
    let tips = chains.iter().map(|chain| tip(chain)).collect();
    (tips, chains)
}

/// Ranks `chains` as the new head set under R6 and writes it, with the
/// status and `recovered_at` that follow (§9.7.1, "Ranking, for `heads`",
/// "Status", "`recovered_at`"). `new_head` is the head the advance made,
/// which must survive the ranking. `before` is the position before the
/// Commit, which "Status" reads.
fn set_heads(
    entry: &mut Entry,
    epochs: Epochs,
    before: Option<&KeyPosition>,
    chains: Vec<Arc<ValidatedChain>>,
    new_head: Option<[u8; 32]>,
) -> Result<(), KeyAdvanceError> {
    let identifier = *entry.position.identifier();
    let ranked = rank(chains).map_err(KeyAdvanceError::Ranking)?;
    if new_head.is_some_and(|head| !ranked.iter().any(|chain| chain.head_digest() == head)) {
        return Err(KeyAdvanceError::NewHeadBeaten { identifier });
    }
    if ranked.len() > MAX_TIPS {
        return Err(KeyAdvanceError::TooManyHeads {
            identifier,
            count: ranked.len(),
        });
    }
    write_heads(entry, epochs, before, ranked)?;
    Ok(())
}

/// Writes `ranked`, the chains R6 left unbeaten, as the heads: Linear on
/// one, and otherwise Contested since the sending epoch, or since the epoch
/// `before` was already Contested from ("Status"). On a Linear result
/// `recovered_at` names the head chain's latest `RootRecovery`, keeping the
/// held value when it names the same event, and a Contested result leaves
/// it unchanged ("`recovered_at`").
pub(super) fn write_heads(
    entry: &mut Entry,
    epochs: Epochs,
    before: Option<&KeyPosition>,
    ranked: Vec<Arc<ValidatedChain>>,
) -> Result<(), UnsafeField> {
    let (tips, chains) = sorted(ranked);
    let heads = match <[HeadPair; 1]>::try_from(tips) {
        Ok([pair]) => Heads::Linear(pair),
        Err(heads) => Heads::Contested {
            heads,
            since: before
                .and_then(KeyPosition::contested_since)
                .unwrap_or(epochs.sending),
        },
    };
    let position = &mut entry.position;
    let recovered_at = match chains.as_slice() {
        [head_chain] => Some(
            head_chain
                .latest_root_recovery_at()
                .map(|recovery| match position.recovered_at() {
                    Some(held)
                        if held.seq() == recovery.sequence
                            && held.event_digest() == recovery.digest =>
                    {
                        Ok(held)
                    }
                    _ => RecoveredAt::new(epochs.created.get(), recovery.sequence, recovery.digest)
                        .map_err(|refused| UnsafeField {
                            field: IntegerField::RecoveredAtSeq,
                            value: refused.value,
                        }),
                })
                .transpose()?,
        ),
        _ => None,
    };
    position.write(
        heads,
        position.presented().to_vec(),
        position.staging().cloned(),
    )?;
    if let Some(recovered_at) = recovered_at {
        position.set_recovered_at(recovered_at);
    }
    entry.chains = Some(chains);
    Ok(())
}

/// Writes `chains` as the `presented` tips (§9.7.1, "For `presented`").
fn set_presented(
    entry: &mut Entry,
    chains: Vec<Arc<ValidatedChain>>,
) -> Result<(), KeyAdvanceError> {
    if chains.len() > MAX_TIPS {
        return Err(KeyAdvanceError::TooManyPresented {
            identifier: *entry.position.identifier(),
            count: chains.len(),
        });
    }
    let (presented, chains) = sorted(chains);
    let position = &mut entry.position;
    position.write(
        position.heads().clone(),
        presented,
        position.staging().cloned(),
    )?;
    entry.chains = Some(chains);
    Ok(())
}

/// Re-attach (§9.7.1): when every head's event, by `seq` and digest, lies
/// on some `presented` tip's chain, `heads` becomes `presented` ranked under
/// R6, `presented` is emptied, and the kept chains are those of the heads.
fn reattach(
    entry: &mut Entry,
    epochs: Epochs,
    before: Option<&KeyPosition>,
) -> Result<(), KeyAdvanceError> {
    let Some(chains) = entry.chains.as_ref() else {
        return Ok(());
    };
    let every_head_lies_on_a_tip = entry.position.heads().pairs().iter().all(|head| {
        chains
            .iter()
            .any(|chain| chain.digest_at(head.seq) == Some(head.event_digest))
    });
    if every_head_lies_on_a_tip {
        let chains = chains.clone();
        set_heads(entry, epochs, before, chains, None)?;
        let position = &mut entry.position;
        position.write(
            position.heads().clone(),
            Vec::new(),
            position.staging().cloned(),
        )?;
    }
    Ok(())
}

/// Staging refresh (§9.7.1): `pending_since` becomes the sending epoch and
/// `staged_by` the committer.
fn stage(position: &mut KeyPosition, view: &CommitView<'_>) -> Result<(), UnsafeField> {
    position.write(
        position.heads().clone(),
        position.presented().to_vec(),
        Some(Staging {
            since: view.epochs.sending,
            by: view.committer,
        }),
    )
}
