//! How a Commit's `KeyHistoryAdvance`s move key positions
//! (`09-security-model.md` §9.7.1, "A position moves only by a committed
//! `KeyHistoryAdvance`"): Inception, Re-presentation, Attach (Extend and
//! Divergence), ranking under §9.7.4.2 R6, Re-attach, status, staging and the
//! pending cap.

use std::collections::BTreeMap;

use scp_did::Identifier;
use scp_event_log::payload::HeadPair;
use scp_kel::{
    CheckStep, EntryVerdict, InceptionRefusal, SetResolution, ValidatedChain, resolve_set,
    validate_entry,
};

use super::{
    AppliedKeyPositions, Entry, KeyAdvanceError, KeyHistoryAdvance, KeyPosition, KeyPositionCommit,
    KeyPositions, LeafHolders, MAX_KEY_ADVANCE_BYTES_PER_COMMIT, MAX_KEY_ADVANCES_PER_COMMIT,
    MAX_PENDING_POSITIONS, RecoveredAt, held, pending,
};
use crate::node::key_events::{FrameEvent, KeyEventFrameError};

/// `MAX_RETAINED_SUFFIXES` (§9.18.17): the most heads, and the most
/// `presented` tips, a position holds.
const MAX_TIPS: usize = scp_event_log::payload::MAX_KEY_POSITION_PAIRS;

/// What every advance of one Commit is checked against.
struct CommitView<'c> {
    sending_epoch: u64,
    /// The epoch the Commit creates: `recovered_at` names it.
    created_epoch: u64,
    committer: Identifier,
    tree: &'c LeafHolders,
    /// The positions before the Commit's first advance, which the status
    /// rule reads ("the position held at most one before the Commit").
    before: &'c KeyPositions,
}

impl KeyPositions {
    /// Applies a Commit's `KeyHistoryAdvance`s in proposal order, each
    /// against the position the advances before it left (§9.7.1), and
    /// returns the positions after the Commit with the payloads it derives.
    /// `self` is unchanged, so a refused Commit leaves nothing behind.
    ///
    /// The count and the byte total are checked before any body is decoded,
    /// and the pending cap after the last advance.
    ///
    /// # Errors
    ///
    /// The [`KeyAdvanceError`] of the first rule the advances break, in
    /// proposal order.
    pub fn apply_commit(
        &self,
        input: KeyPositionCommit<'_>,
    ) -> Result<AppliedKeyPositions, KeyAdvanceError> {
        check_bounds(input.advances)?;
        let created_epoch =
            input
                .sending_epoch
                .checked_add(1)
                .ok_or(KeyAdvanceError::EpochExhausted {
                    epoch: input.sending_epoch,
                })?;
        let view = CommitView {
            sending_epoch: input.sending_epoch,
            created_epoch,
            committer: *input.committer,
            tree: input.tree,
            before: self,
        };
        let mut next = self.clone();
        let mut order: Vec<Identifier> = Vec::new();
        for body in input.advances {
            let advance = KeyHistoryAdvance::decode(body)?;
            let identifier = advance.identifier();
            let holds_leaf = input.tree.holds(&identifier);
            if !holds_leaf && !input.committer_grants_member_invite {
                return Err(KeyAdvanceError::NeedsMemberInvite { identifier });
            }
            next.advance(&view, advance.frame().events(), identifier, holds_leaf)?;
            if !order.contains(&identifier) {
                order.push(identifier);
            }
        }
        next.check_pending_cap(input.tree, input.sending_epoch)?;
        let derived_leaves = order
            .iter()
            .map(|identifier| {
                next.position(identifier)
                    .ok_or(KeyAdvanceError::NoPosition {
                        identifier: *identifier,
                    })
                    .and_then(KeyPosition::payload)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(AppliedKeyPositions {
            positions: next,
            derived_leaves,
        })
    }

    /// Applies one advance's frame to the position of `identifier`.
    fn advance(
        &mut self,
        view: &CommitView<'_>,
        events: &[FrameEvent<'_>],
        identifier: Identifier,
        holds_leaf: bool,
    ) -> Result<(), KeyAdvanceError> {
        let key = identifier.to_string();
        let Some(entry) = self.entries.get_mut(&key) else {
            // Inception: the context holds no position for the identifier.
            let chain = incept(identifier, events)?;
            let mut entry = Entry {
                position: KeyPosition {
                    identifier,
                    heads: Vec::new(),
                    contested_since: None,
                    presented: Vec::new(),
                    pending_since: None,
                    staged_by: None,
                    recovered_at: None,
                    reseat: None,
                },
                chains: None,
            };
            set_heads(&mut entry, view, vec![chain], None)?;
            stage(&mut entry.position, view);
            self.entries.insert(key, entry);
            return Ok(());
        };
        if held(&entry.position, view.tree, view.sending_epoch) {
            attach(entry, view, events)?;
            if !holds_leaf {
                stage(&mut entry.position, view);
            }
        } else {
            // Re-presentation: the position exists and is not held. Any
            // earlier `presented` is replaced.
            let chain = incept(identifier, events)?;
            set_presented(entry, vec![chain])?;
            stage(&mut entry.position, view);
            reattach(entry, view)?;
        }
        Ok(())
    }

    /// The pending cap: after the Commit's last advance, no `staged_by`
    /// stages more than `MAX_PENDING_POSITIONS` positions pending in the
    /// sending epoch (§9.7.1). Each stager has its own cap. It reads
    /// `pending_since`, `staged_by`, the tree and the epoch, and nothing
    /// else.
    fn check_pending_cap(&self, tree: &LeafHolders, epoch: u64) -> Result<(), KeyAdvanceError> {
        let mut counts: BTreeMap<String, (Identifier, usize)> = BTreeMap::new();
        for entry in self.entries.values() {
            let position = &entry.position;
            if let Some(staged_by) = position
                .staged_by
                .filter(|_| pending(position, tree, epoch))
            {
                let slot = counts
                    .entry(staged_by.to_string())
                    .or_insert((staged_by, 0));
                slot.1 = slot.1.saturating_add(1);
            }
        }
        match counts
            .into_values()
            .find(|(_, count)| *count > MAX_PENDING_POSITIONS)
        {
            Some((staged_by, count)) => Err(KeyAdvanceError::PendingCap { staged_by, count }),
            None => Ok(()),
        }
    }
}

/// The count and byte-total bounds (§9.7.1, "Where advances ride"), checked
/// before any body is decoded, the total with saturating addition.
fn check_bounds(advances: &[Vec<u8>]) -> Result<(), KeyAdvanceError> {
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
    events: &[FrameEvent<'_>],
) -> Result<ValidatedChain, KeyAdvanceError> {
    let (first, rest) = events
        .split_first()
        .ok_or(KeyAdvanceError::Frame(KeyEventFrameError::NoEvents))?;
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
    extend(identifier, chain, rest)
}

/// `chain` extended by `events`, each checked by §9.7.4.2's check order,
/// steps 1 to 9, against the state its predecessor leaves. The first
/// failure, a copy-level defect included, refuses the advance.
fn extend(
    identifier: Identifier,
    chain: ValidatedChain,
    events: &[FrameEvent<'_>],
) -> Result<ValidatedChain, KeyAdvanceError> {
    events.iter().try_fold(chain, |chain, event| {
        chain
            .extend(event.unit())
            .map_err(|(_, discarded)| KeyAdvanceError::EventInvalid {
                identifier,
                seq: event.sequence(),
                step: discarded.stage(),
            })
    })
}

/// The digest of `chain`'s event at `seq`, or `None` past its head.
fn digest_at(chain: &ValidatedChain, seq: u64) -> Option<[u8; 32]> {
    usize::try_from(seq)
        .ok()
        .and_then(|index| chain.event_digests().nth(index))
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
    events: &[FrameEvent<'_>],
) -> Result<(), KeyAdvanceError> {
    let identifier = entry.position.identifier;
    let first = events
        .first()
        .ok_or(KeyAdvanceError::Frame(KeyEventFrameError::NoEvents))?;
    let s = first.sequence();
    let Some(predecessor_seq) = s.checked_sub(1) else {
        return Err(KeyAdvanceError::ZeroSequenceOnHeld { identifier });
    };
    let predecessor = *first.predecessor();
    let mut kept = entry
        .chains
        .clone()
        .ok_or(KeyAdvanceError::ChainBytesAbsent { identifier })?;
    let attaches = |chain: &ValidatedChain| digest_at(chain, predecessor_seq) == Some(predecessor);
    if kept
        .iter()
        .any(|chain| attaches(chain) && digest_at(chain, s) == Some(first.digest()))
    {
        return Err(KeyAdvanceError::FirstEventEqualsKept { identifier, seq: s });
    }
    let base = match kept
        .iter()
        .position(|chain| chain.head_sequence() == predecessor_seq && attaches(chain))
    {
        // Extend: that tip is replaced by the frame's last event.
        Some(index) => kept.remove(index),
        // Divergence: the frame's last event joins the tip set.
        None => kept
            .iter()
            .find(|chain| attaches(chain))
            .and_then(|chain| chain.prefix(predecessor_seq))
            .ok_or(KeyAdvanceError::NoAttachment { identifier, seq: s })?,
    };
    let advanced = extend(identifier, base, events)?;
    let new_tip = advanced.head_digest();
    kept.push(advanced);
    if entry.position.presented.is_empty() {
        set_heads(entry, view, kept, Some(new_tip))
    } else {
        // `presented` tips are not ranked against each other until they
        // re-attach.
        set_presented(entry, kept)?;
        reattach(entry, view)
    }
}

/// The chains of `chains` R6 leaves unbeaten: the winner alone, or every
/// chain of a tie (§9.7.4.2 R6, R7), in input order.
fn rank(chains: Vec<ValidatedChain>) -> Result<Vec<ValidatedChain>, KeyAdvanceError> {
    let unbeaten: Vec<[u8; 32]> = match resolve_set(&chains).map_err(KeyAdvanceError::Ranking)? {
        SetResolution::Winner { head } => vec![head],
        SetResolution::Tie { heads, .. } => heads,
        SetResolution::Empty => Vec::new(),
    };
    let mut ranked: Vec<ValidatedChain> = Vec::with_capacity(unbeaten.len());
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
fn sorted(mut chains: Vec<ValidatedChain>) -> (Vec<HeadPair>, Vec<ValidatedChain>) {
    chains.sort_by_key(ValidatedChain::head_digest);
    let tips = chains.iter().map(tip).collect();
    (tips, chains)
}

/// Ranks `chains` as the new head set under R6 and writes it, with the
/// status and `recovered_at` that follow (§9.7.1, "Ranking, for `heads`",
/// "Status", "`recovered_at`"). `new_head` is the head the advance made,
/// which must survive the ranking.
fn set_heads(
    entry: &mut Entry,
    view: &CommitView<'_>,
    chains: Vec<ValidatedChain>,
    new_head: Option<[u8; 32]>,
) -> Result<(), KeyAdvanceError> {
    let identifier = entry.position.identifier;
    let ranked = rank(chains)?;
    if new_head.is_some_and(|head| !ranked.iter().any(|chain| chain.head_digest() == head)) {
        return Err(KeyAdvanceError::NewHeadBeaten { identifier });
    }
    if ranked.len() > MAX_TIPS {
        return Err(KeyAdvanceError::TooManyHeads {
            identifier,
            count: ranked.len(),
        });
    }
    let (heads, chains) = sorted(ranked);
    let position = &mut entry.position;
    position.contested_since = if heads.len() > 1 {
        Some(
            view.before
                .position(&identifier)
                .filter(|before| before.heads.len() > 1)
                .and_then(|before| before.contested_since)
                .unwrap_or(view.sending_epoch),
        )
    } else {
        None
    };
    if let [head_chain] = chains.as_slice() {
        let recovered_at = head_chain
            .latest_root_recovery()
            .map(|(seq, event_digest)| match position.recovered_at {
                Some(held) if held.seq == seq && held.event_digest == event_digest => held,
                _ => RecoveredAt {
                    epoch: view.created_epoch,
                    seq,
                    event_digest,
                },
            });
        if recovered_at != position.recovered_at {
            // "An advance that moves `recovered_at` sets `reseat` to null."
            position.reseat = None;
        }
        position.recovered_at = recovered_at;
    }
    position.heads = heads;
    entry.chains = Some(chains);
    Ok(())
}

/// Writes `chains` as the `presented` tips (§9.7.1, "For `presented`").
fn set_presented(entry: &mut Entry, chains: Vec<ValidatedChain>) -> Result<(), KeyAdvanceError> {
    if chains.len() > MAX_TIPS {
        return Err(KeyAdvanceError::TooManyPresented {
            identifier: entry.position.identifier,
            count: chains.len(),
        });
    }
    let (presented, chains) = sorted(chains);
    entry.position.presented = presented;
    entry.chains = Some(chains);
    Ok(())
}

/// Re-attach (§9.7.1): when every head's event, by `seq` and digest, lies
/// on some `presented` tip's chain, `heads` becomes `presented` ranked under
/// R6, `presented` is emptied, and the kept chains are those of the heads.
fn reattach(entry: &mut Entry, view: &CommitView<'_>) -> Result<(), KeyAdvanceError> {
    let Some(chains) = entry.chains.as_ref() else {
        return Ok(());
    };
    let every_head_lies_on_a_tip = entry.position.heads.iter().all(|head| {
        chains
            .iter()
            .any(|chain| digest_at(chain, head.seq) == Some(head.event_digest))
    });
    if every_head_lies_on_a_tip {
        let chains = chains.clone();
        set_heads(entry, view, chains, None)?;
        entry.position.presented = Vec::new();
    }
    Ok(())
}

/// Staging refresh (§9.7.1): `pending_since` becomes the sending epoch and
/// `staged_by` the committer.
const fn stage(position: &mut KeyPosition, view: &CommitView<'_>) {
    position.pending_since = Some(view.sending_epoch);
    position.staged_by = Some(view.committer);
}
