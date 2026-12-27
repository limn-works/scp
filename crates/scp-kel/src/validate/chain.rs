//! [`ValidatedChain`]: a chain every event of which passed R3's check order
//! from the inception (§9.7.4.2), and the only way to hold one.

use std::collections::BTreeMap;
use std::sync::Arc;

use scp_did::{EntryRole, Identifier, KeyCondition, StandingCommitment};

use super::change::ValidatedChange;
use super::check::{Accepted, Signing, check_successor};
use super::defect::Discarded;
use super::verdicts::Strict;
use crate::{
    EventKind, InstalledRootSet, KeyStateSnapshot, StandingRootDeclaration, prerotation_commitment,
};

/// One event of a valid chain and the state standing after it. The three
/// states are shared with every chain that holds the event, so a fork or a
/// prefix copies no state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChainEvent {
    pub(super) digest: [u8; 32],
    pub(super) sequence: u64,
    pub(super) kind: EventKind,
    /// Whether this event carries a `StandingRoot` signer group: on a
    /// validated event, a threshold of signatures verifying against the root
    /// standing at its predecessor (§9.7.4.2 R6's rank-1 test). Only a
    /// `CommitmentRollover` and a `RootRecovery{CoSigns}` carry one. On the
    /// unsigned-candidate path no signature was verified, and no reader of a
    /// `ValidatedChange` sees this flag.
    pub(super) reveal_root_cosigned: bool,
    /// Field 5: what a `RootRecovery` declares about the standing root, and
    /// `None` for every other kind (§9.7.4.2, field 5).
    pub(super) standing_root: Option<StandingRootDeclaration>,
    /// The event unit that carried the event, byte for byte: the copy R9
    /// keeps, persists, and counts toward its byte bound.
    pub(super) unit: Arc<[u8]>,
    /// The root standing after the event.
    pub(super) root: Arc<InstalledRootSet>,
    /// The commitment standing after the event.
    pub(super) commitment: Arc<StandingCommitment>,
    /// The latest snapshot at or before the event.
    pub(super) snapshot: Arc<KeyStateSnapshot>,
    /// What R3 resolved in that snapshot.
    pub(super) resolved: ResolvedKeys,
}

/// What R3's snapshot checks resolve in a snapshot they accept, kept so no
/// reader of the key state re-derives it fallibly: the one `Current` key in
/// the service role, which must be `#active`, and the count of `Current`
/// root members, which R3 bounds at `MAX_ROOT_SET_SIZE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ResolvedKeys {
    /// The one `Current` `#active` key.
    pub(super) active: [u8; 33],
    /// The count of `Current` `RootMember` entries.
    pub(super) root_count: u32,
}

/// What an earlier event listed a P-256 point as. Keys and host wrapping
/// keys are one space of points on a chain (§9.7.4.2 **Installation**), so
/// a chain answers "listed earlier" for a point whatever field it sat in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListedPoint {
    /// A key, installed in this role, a `Host` role with the `host_wrap_key`
    /// listed beside it at installation. R3 discards a later snapshot that
    /// lists the key in another role ("a key listed in a role other than the
    /// one it was installed in") or with another wrap key ("a `Host` entry
    /// whose `host_wrap_key` differs from the one listed when its key was
    /// installed").
    Key(EntryRole),
    /// A `Host` entry's `host_wrap_key`.
    HostWrapKey,
    /// A next-set key a reveal revealed.
    Revealed,
}

/// Every point an event of the chain listed, as a key in any role, as a
/// `host_wrap_key`, or as a revealed next-set key, each at the first
/// listing position, and the same points by their pre-rotation commitment,
/// which commitment freshness reads (§9.7.4.2 **Installation**,
/// **Commitment freshness**). R3 discards any second listing of a point
/// in another field, so each point carries one [`ListedPoint`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ListedPoints {
    by_point: BTreeMap<[u8; 33], (ListedPoint, u64)>,
    by_commitment: BTreeMap<[u8; 32], (ListedPoint, u64)>,
}

impl ListedPoints {
    fn record(&mut self, point: [u8; 33], listed: ListedPoint, position: u64) {
        self.by_point.entry(point).or_insert((listed, position));
        self.by_commitment
            .entry(prerotation_commitment(&point))
            .or_insert((listed, position));
    }

    /// The points events through `position` listed, for the chain's prefix.
    fn through(&self, position: u64) -> Self {
        Self {
            by_point: filter_positions(&self.by_point, position, |(_, at)| *at),
            by_commitment: filter_positions(&self.by_commitment, position, |(_, at)| *at),
        }
    }
}

/// One event of a [`ValidatedChain`], as fork ranking and retention read it
/// (§9.7.4.2 R6, R9). `pub` only inside the private `validate` module: no
/// caller outside scp-kel reads a chain's events.
#[derive(Debug, Clone, Copy)]
pub struct EventView<'c> {
    /// The event's preimage digest, which every comparison reads (R9).
    pub digest: [u8; 32],
    /// The event's sequence.
    pub sequence: u64,
    /// The event's kind.
    pub kind: EventKind,
    /// Whether this event carries a `StandingRoot` signer group, which on a
    /// validated chain verified against the root standing at its
    /// predecessor (R6).
    pub reveal_root_cosigned: bool,
    /// Field 5: what a `RootRecovery` declares about the standing root, and
    /// `None` for every other kind, which R10's extending arm reads to find
    /// a `RootRecovery{Lost}`.
    pub standing_root: Option<StandingRootDeclaration>,
    /// The unit that carried the event, byte for byte: the copy R9 keeps,
    /// persists, and counts toward its byte bound.
    pub unit: &'c [u8],
}

/// What one position of a valid chain leaves standing, read by
/// [`replay`](crate::replay) and [`key_state_at`](crate::key_state_at).
/// Private to the validator: a caller reads a position through those two.
pub(super) struct StandingState<'c> {
    /// The position's event digest.
    pub(super) digest: [u8; 32],
    /// The position's sequence.
    pub(super) sequence: u64,
    /// The latest snapshot at or before the position (R8).
    pub(super) snapshot: &'c KeyStateSnapshot,
    /// The standing commitment at the position (R8, R4).
    pub(super) commitment: &'c StandingCommitment,
    /// What R3 resolved in the snapshot.
    pub(super) resolved: ResolvedKeys,
}

impl<'c> StandingState<'c> {
    fn of(event: &'c ChainEvent) -> Self {
        Self {
            digest: event.digest,
            sequence: event.sequence,
            snapshot: &event.snapshot,
            commitment: &event.commitment,
            resolved: event.resolved,
        }
    }
}

/// A chain every event of which passed every step of R3's check order, from
/// an inception that recomputes to the chain's identifier (§9.7.4.2 R2, R3).
///
/// Its fields are private and it has no `new`, `Default`, `From` or
/// deserializer: [`validate_entry`](super::validate_entry),
/// [`extend`](Self::extend) and [`prefix`](Self::prefix) are the only ways
/// to hold one, and it is never empty.
///
/// ```compile_fail,E0451
/// # use scp_kel::ValidatedChain;
/// let chain = ValidatedChain { state: todo!() };
/// ```
///
/// ```compile_fail,E0599
/// # use scp_kel::ValidatedChain;
/// let chain = ValidatedChain::new();
/// ```
///
/// ```compile_fail,E0599
/// # use scp_kel::ValidatedChain;
/// let chain = ValidatedChain::default();
/// ```
///
/// The positive control: [`validate_entry`](super::validate_entry) holds
/// one.
///
/// ```
/// # use scp_kel::{EntryVerdict, validate_entry};
/// # use scp_kel::ValidatedChain;
/// fn head(verdict: &EntryVerdict) -> Option<[u8; 32]> {
///     match verdict {
///         EntryVerdict::Valid { chains } => chains.single().map(ValidatedChain::head_digest),
///         EntryVerdict::InceptionInvalid { .. } | EntryVerdict::NoInception => None,
///     }
/// }
/// let units: [&[u8]; 0] = [];
/// assert_eq!(head(&validate_entry(&scp_did::Identifier::ZERO, &units).verdict), None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedChain {
    /// Boxed, so a chain moves as one pointer through `extend` and every
    /// verdict that carries it.
    state: Box<State>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    identifier: Identifier,
    inception: ChainEvent,
    later: Vec<ChainEvent>,
    /// Every point an event listed: each installed key, each installed
    /// `Host` entry's `host_wrap_key`, and each revealed key. A host key
    /// keeps its installed wrapping key (R3), so these are every wrapping
    /// key the chain has listed.
    points: ListedPoints,
    /// Every commitment an event fixed, at the first fixing position.
    fixed: BTreeMap<[u8; 32], u64>,
    /// Every key an event dropped `Compromised{from}`: the key, then `from`
    /// and the dropping event's position. A key list names a dropped key
    /// only in the event that drops it (R8), so this is the one place a
    /// reader finds the entry once later events stand above it.
    compromised: BTreeMap<[u8; 33], (u64, u64)>,
    /// Every key an event dropped, in any condition other than `Current`,
    /// and the dropping event's position. A key list names a dropped key
    /// only in the event that drops it (R8), and a key's drop is final in
    /// every role (§9.7.4.2 **Installation**), so each key has one.
    dropped: BTreeMap<[u8; 33], u64>,
}

/// A `RootRecovery` on a chain: its sequence and its preimage digest
/// (`09-security-model.md` §9.7.4.2 R9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootRecoveryAt {
    /// The event's sequence.
    pub sequence: u64,
    /// The event's preimage digest.
    pub digest: [u8; 32],
}

impl ValidatedChain {
    /// The chain holding one accepted inception.
    pub(super) fn from_inception(identifier: Identifier, accepted: &Accepted) -> Self {
        let mut chain = Self {
            state: Box::new(State {
                identifier,
                inception: accepted.event.clone(),
                later: Vec::new(),
                points: ListedPoints::default(),
                fixed: BTreeMap::new(),
                compromised: BTreeMap::new(),
                dropped: BTreeMap::new(),
            }),
        };
        chain.record(accepted);
        chain
    }

    /// Appends an event [`check_successor`] accepted at the next position.
    pub(super) fn push(&mut self, accepted: &Accepted) {
        self.state.later.push(accepted.event.clone());
        self.record(accepted);
    }

    fn record(&mut self, accepted: &Accepted) {
        let position = accepted.event.sequence;
        let points = &mut self.state.points;
        for (key, role) in &accepted.installed {
            points.record(*key, ListedPoint::Key(*role), position);
            if let Some(wrap) = role.wrap_key() {
                points.record(wrap, ListedPoint::HostWrapKey, position);
            }
        }
        for key in &accepted.revealed {
            points.record(*key, ListedPoint::Revealed, position);
        }
        for commitment in &accepted.fixed {
            self.state.fixed.entry(*commitment).or_insert(position);
        }
        for entry in &accepted.effect.dropped_keys {
            self.state.dropped.entry(entry.key).or_insert(position);
            if entry.condition == KeyCondition::Compromised {
                self.state
                    .compromised
                    .entry(entry.key)
                    .or_insert((entry.compromised_from, position));
            }
        }
    }

    /// The `from` of the `Compromised` entry an event of the chain lists for
    /// `key`, a SEC1 compressed point, wherever on the chain that event
    /// sits (`09-security-model.md` §9.7.1, "The class reads that entry
    /// wherever on the chain it sits"), or `None` when no event drops `key`
    /// `Compromised`. One map lookup, whatever the chain's length.
    #[must_use]
    pub fn compromised_from(&self, key: &[u8; 33]) -> Option<u64> {
        self.state.compromised.get(key).map(|(from, _)| *from)
    }

    /// Whether the event at `position` is the event of the chain that drops
    /// `key`, a SEC1 compressed point, from `Current`: the state-carrying
    /// event whose key list first names it in another condition (§9.7.4.2
    /// R8). An event that carries no key list, such as a
    /// `CommitmentRollover`, drops no key. One map lookup, whatever the
    /// chain's length.
    #[must_use]
    pub(crate) fn drops_at(&self, key: &[u8; 33], position: u64) -> bool {
        self.state.dropped.get(key) == Some(&position)
    }

    /// The position of the event of the chain that drops `key`, a SEC1
    /// compressed point, in a condition other than `Current`, when that
    /// position is above `after`; `None` otherwise, `after` at or past the
    /// head included. A key list names a dropped key only in the event that
    /// drops it (§9.7.4.2 R8), so that event is the first one that lists the
    /// key other than `Current`. One map lookup, whatever the chain's length.
    #[must_use]
    pub(crate) fn first_drop_after(&self, key: &[u8; 33], after: u64) -> Option<u64> {
        self.state
            .dropped
            .get(key)
            .copied()
            .filter(|position| *position > after)
    }

    /// The identifier the chain's inception recomputes to.
    #[must_use]
    pub fn identifier(&self) -> Identifier {
        self.state.identifier
    }

    /// The digest of the chain's last event.
    #[must_use]
    pub fn head_digest(&self) -> [u8; 32] {
        self.head().digest
    }

    /// The sequence of the chain's last event, which is its position.
    #[must_use]
    pub fn head_sequence(&self) -> u64 {
        self.head().sequence
    }

    /// Each event's preimage digest, from the inception to the head: what a
    /// store reads to tell which of the events it holds lie on this chain
    /// (§9.7.4.2 R9: "An event is identified by its preimage digest").
    pub fn event_digests(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        std::iter::once(&self.state.inception)
            .chain(&self.state.later)
            .map(|event| event.digest)
    }

    /// The sequence and preimage digest of the latest `RootRecovery` on the
    /// chain, or `None` when the chain holds none: what a key position's
    /// `recovered_at` names on its sole head chain (`09-security-model.md`
    /// §9.7.1, "`recovered_at`"), and the one scan a
    /// [`ResolvedState`](crate::ResolvedState) reads for its latest recovery.
    #[must_use]
    pub fn latest_root_recovery_at(&self) -> Option<RootRecoveryAt> {
        std::iter::once(&self.state.inception)
            .chain(&self.state.later)
            .rev()
            .find(|event| event.kind == EventKind::RootRecovery)
            .map(|event| RootRecoveryAt {
                sequence: event.sequence,
                digest: event.digest,
            })
    }

    /// The preimage digest of the chain's event at `position`, or `None`
    /// past the head. Positions run from zero without a gap, so it reads one
    /// event and walks none.
    #[must_use]
    pub fn digest_at(&self, position: u64) -> Option<[u8; 32]> {
        position
            .checked_sub(1)
            .map_or(Some(self.state.inception.digest), |later| {
                usize::try_from(later)
                    .ok()
                    .and_then(|index| self.state.later.get(index))
                    .map(|event| event.digest)
            })
    }

    pub(super) fn head(&self) -> &ChainEvent {
        self.state.later.last().unwrap_or(&self.state.inception)
    }

    /// The state standing after the head: R8's latest snapshot and the
    /// standing commitment, which [`replay`](crate::replay) composes.
    pub(super) fn head_state(&self) -> StandingState<'_> {
        StandingState::of(self.head())
    }

    /// The state standing after the event whose preimage digest is
    /// `digest`, where that event is on the chain. Digests along one chain
    /// are distinct, because each binds its predecessor's.
    pub(super) fn state_at(&self, digest: &[u8; 32]) -> Option<StandingState<'_>> {
        std::iter::once(&self.state.inception)
            .chain(&self.state.later)
            .find(|event| event.digest == *digest)
            .map(StandingState::of)
    }

    /// Every event of the chain, from the inception to the head.
    pub(crate) fn events(&self) -> impl Iterator<Item = EventView<'_>> + '_ {
        std::iter::once(&self.state.inception)
            .chain(&self.state.later)
            .map(|event| EventView {
                digest: event.digest,
                sequence: event.sequence,
                kind: event.kind,
                reveal_root_cosigned: event.reveal_root_cosigned,
                standing_root: event.standing_root,
                unit: &event.unit,
            })
    }

    /// Whether every reveal-authorized event at sequences 1 through
    /// `position` carries a root signature verifying against the root
    /// standing at its predecessor: R9's early-stop condition on a tied
    /// pair's shared prefix past the inception (§9.7.4.2 R9, the fetch
    /// bound).
    pub(crate) fn reveals_root_cosigned_through(&self, position: u64) -> bool {
        self.events()
            .skip(1)
            .take_while(|event| event.sequence <= position)
            .filter(|event| event.kind.is_reveal_authorized())
            .all(|event| event.reveal_root_cosigned)
    }

    /// Every event's preimage digest and the unit that carried it, from the
    /// inception to the head: the copies R9 keeps and persists, and the raw
    /// units a controller persists its retained log as and re-validates on
    /// load (§9.7.4.2 R10).
    pub fn units(&self) -> impl Iterator<Item = ([u8; 32], Arc<[u8]>)> + '_ {
        std::iter::once(&self.state.inception)
            .chain(&self.state.later)
            .map(|event| (event.digest, Arc::clone(&event.unit)))
    }

    /// The count of leading events this chain and `other` share, compared
    /// by preimage digest and never by bytes (§9.7.4.2 R9: "An event is
    /// identified by its preimage digest, and every comparison reads that
    /// digest and never the bytes"). Zero where the inceptions differ,
    /// which only chains of two identifiers can show.
    pub(crate) fn shared_prefix_len(&self, other: &Self) -> usize {
        self.events()
            .zip(other.events())
            .take_while(|(left, right)| left.digest == right.digest)
            .count()
    }

    /// `longer` with this chain's copy of every leading event the two share
    /// by preimage digest, and `longer`'s own events past them: where this
    /// chain is a prefix of `longer`, this chain extended by `longer`'s
    /// further events.
    ///
    /// §9.7.4.2 R9: "a party holding a valid event that receives a
    /// byte-different valid event with the same digest keeps the copy it
    /// holds". Two events of one digest carry one preimage, so every state
    /// `longer` derived from them is the state this chain derived; only the
    /// copy, which [`EventView::unit`] reads, differs.
    pub(crate) fn extended_by(&self, longer: Self) -> Self {
        let mut state = longer.state;
        if state.inception.digest == self.state.inception.digest {
            state.inception = self.state.inception.clone();
            for (theirs, mine) in state.later.iter_mut().zip(&self.state.later) {
                if theirs.digest != mine.digest {
                    break;
                }
                *theirs = mine.clone();
            }
        }
        Self { state }
    }

    /// Each event at and past `position`, as its preimage digest and the
    /// length of the unit that carried it: what R9's byte bound counts for a
    /// divergent suffix whose first event sits at `position`, once per
    /// digest across every suffix retained.
    pub(crate) fn unit_lens_from(
        &self,
        position: u64,
    ) -> impl Iterator<Item = ([u8; 32], u64)> + '_ {
        self.events()
            .filter(move |event| event.sequence >= position)
            .map(|event| {
                (
                    event.digest,
                    u64::try_from(event.unit.len()).unwrap_or(u64::MAX),
                )
            })
    }

    /// The count of events the chain holds, the inception included.
    pub(crate) fn len(&self) -> usize {
        self.state.later.len().saturating_add(1)
    }

    /// The position the next event takes: the count of events held.
    pub(super) fn next_position(&self) -> u64 {
        self.head().sequence.saturating_add(1)
    }

    /// What an event of the chain listed `point` as, in any field.
    pub(super) fn listed(&self, point: &[u8; 33]) -> Option<ListedPoint> {
        self.state
            .points
            .by_point
            .get(point)
            .map(|(listed, _)| *listed)
    }

    /// What an event of the chain listed the point whose pre-rotation
    /// commitment is `commitment` as, in any field.
    pub(super) fn listed_commitment(&self, commitment: &[u8; 32]) -> Option<ListedPoint> {
        self.state
            .points
            .by_commitment
            .get(commitment)
            .map(|(listed, _)| *listed)
    }

    pub(super) fn was_fixed(&self, commitment: &[u8; 32]) -> bool {
        self.state.fixed.contains_key(commitment)
    }

    /// Runs steps 1 through 9 of R3's check order on one event unit as the
    /// next position, and returns the chain extended by it, or the chain
    /// unchanged with the unit's [`Discarded`] (§9.7.4.2 R3, R10). The chain
    /// moves through, so neither outcome copies it.
    ///
    /// It runs the code [`validate_entry`](super::validate_entry) runs for
    /// a unit read for that position. The [`Discarded`] names the unit as
    /// served index zero.
    ///
    /// # Errors
    ///
    /// The chain, unchanged, and the [`Discarded`] the unit's first failing
    /// check reports.
    pub fn extend(mut self, unit: &[u8]) -> Result<Self, (Self, Discarded)> {
        match check_successor(&self, unit, Signing::Signed, &mut Strict) {
            Ok(accepted) => {
                self.push(&accepted);
                Ok(self)
            }
            Err(defect) => {
                let position = self.next_position();
                Err((self, Discarded::read(0, position, defect)))
            }
        }
    }

    /// The valid chain through `position`, inclusive: a prefix of a valid
    /// chain is valid (§9.7.4.2 R3). `None` past the head.
    #[must_use]
    pub fn prefix(&self, position: u64) -> Option<Self> {
        if position > self.head_sequence() {
            return None;
        }
        Some(Self {
            state: Box::new(State {
                identifier: self.state.identifier,
                inception: self.state.inception.clone(),
                later: self
                    .state
                    .later
                    .iter()
                    .filter(|event| event.sequence <= position)
                    .cloned()
                    .collect(),
                points: self.state.points.through(position),
                fixed: filter_positions(&self.state.fixed, position, |at| *at),
                compromised: filter_positions(&self.state.compromised, position, |(_, at)| *at),
                dropped: filter_positions(&self.state.dropped, position, |at| *at),
            }),
        })
    }

    /// Runs R3's check order through step 8 on an unsigned candidate's
    /// signed preimage, separator included, as the next position: the code
    /// [`extend`](Self::extend) runs, without the walk, sub-check 7b and
    /// step 9, which read signatures the candidate does not carry yet
    /// (§9.7.4.2 R10).
    ///
    /// # Errors
    ///
    /// The [`Discarded`] the candidate's first failing check reports.
    pub fn validate_change(&self, candidate_preimage: &[u8]) -> Result<ValidatedChange, Discarded> {
        check_successor(self, candidate_preimage, Signing::Unsigned, &mut Strict)
            .map(ValidatedChange::from_accepted)
            .map_err(|defect| Discarded::read(0, self.next_position(), defect))
    }
}

/// The entries of `map` whose position, which `at` reads from the value,
/// is at or before `position`: the state a prefix through `position` holds.
fn filter_positions<K: Ord + Copy, V: Copy>(
    map: &BTreeMap<K, V>,
    position: u64,
    at: impl Fn(&V) -> u64,
) -> BTreeMap<K, V> {
    map.iter()
        .filter(|(_, value)| at(value) <= position)
        .map(|(key, value)| (*key, *value))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{RootRecoveryAt, ValidatedChain};
    use crate::{EntryVerdict, EventKind, validate_entry};

    /// Spec 25 Vector 41's preimage.
    const V41_PREIMAGE: &str = concat!(
        "5343502d4b454c2d4556454e542d56313a010000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000100",
        "00000001010000000000000001033b1cac23f45cf1cdfdf0b32f8f777b99166c",
        "1b69649c2295b1517883d47f3027000000010000000100000002033b1cac23f4",
        "5cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f30270101000000",
        "000000000001010223702a648232f2d00713de9289753c2fbd4c4efa7e1e3390",
        "5e3723a412b20aea020100000000000000000101020000000000000000000000",
        "000000000000000000000000000000000000000000000000000100000001421b",
        "e508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb0101",
        "00000001",
    );
    /// Spec 25 Vector 41's raw signature.
    const V41_SIGNATURE: &str = concat!(
        "8d5c42a8f3082785c0edf45ab32a83281a6aab252cbad008388a6ea7bf52da05",
        "35819066579126c5f4f369fbbe38e8c1a7be35abc913219e517265455a0e9f59",
    );
    /// Spec 25 Vector 41's identifier.
    const V41_IDENTIFIER: &str = "ebc1e8772eea5bd4c8c6e7a6f4e741f1e944a585fd40f9bae2e14749355c7e1f";
    /// Spec 25 Vector 54's preimage: `RootRecovery{CoSigns}` on Vector 41.
    const V54_PREIMAGE: &str = concat!(
        "5343502d4b454c2d4556454e542d56313a04ebc1e8772eea5bd4c8c6e7a6f4e7",
        "41f1e944a585fd40f9bae2e14749355c7e1f0000000000000001c339ba3c070f",
        "c055d1d5818108d2d246097338f745991112a2a170e6d7845e08010000000100",
        "0000000100000000010000000001010000000101000000010100000001026fc6",
        "523b7b1e22ff3fbce8740cfbb7cbc816501864bf40f683db69c860d1a6700000",
        "0001034c3e84e8da62f05b0a280d5a0426e24bde13c6fa023c567333bece3bc1",
        "497c53000000010000000100000004034c3e84e8da62f05b0a280d5a0426e24b",
        "de13c6fa023c567333bece3bc1497c53010100000000000000000101026188be",
        "77992cb98024f995da162f844f534e4a7f8fca8dc7b1d0cb4b54ce4c64020100",
        "000000000000000101033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c",
        "2295b1517883d47f30270102000000000000000001010223702a648232f2d007",
        "13de9289753c2fbd4c4efa7e1e33905e3723a412b20aea020200000000000000",
        "0001010200000000000000000000000000000000000000000000000000000000",
        "0000000000000000010000000141def207e7438655edf2766aa2fe0c96ef5f89",
        "8233fb5ba16c56a3f7765aa8bd010100000001",
    );
    /// Spec 25 Vector 54's signature field.
    const V54_SIGNATURE_FIELD: &str = concat!(
        "5f9fa7fae82dfbfce83ff79e0aa55515825f95b934be3e8116b0ceffe9b8a00c",
        "60687affb344e491604c5c7c3c9cbb0525b4968a02098b6cb6067712553c26b8",
        "091d998f4779e52e2b80803dd6539a150aabb3919146fcef6f758badecf32fa6",
        "0f825eb890fd326acc65a4d7e1ad5b58762b8ac930e0dd9ff4c3135fb9b8094e",
        "9853f4b6fc7575984c18e4d7b8e803137c596476351abd737595774fc479949a",
        "61c4abb2b5cd9c9c195aab49a109b479bb94818122d429b579a0f7ab945203ae",
    );
    /// Spec 25 Vector 55's preimage: `RootRecovery{Lost}` on Vector 41.
    const V55_PREIMAGE: &str = concat!(
        "5343502d4b454c2d4556454e542d56313a04ebc1e8772eea5bd4c8c6e7a6f4e7",
        "41f1e944a585fd40f9bae2e14749355c7e1f0000000000000001c339ba3c070f",
        "c055d1d5818108d2d246097338f745991112a2a170e6d7845e08020000000100",
        "00000001000000000101000000010100000001026fc6523b7b1e22ff3fbce874",
        "0cfbb7cbc816501864bf40f683db69c860d1a67000000001026bf1355bb40ab8",
        "6b1f3d2e776e08da67e754a5dfeeb706b67d7483d09451c4ce00000001000000",
        "0100000004026bf1355bb40ab86b1f3d2e776e08da67e754a5dfeeb706b67d74",
        "83d09451c4ce01010000000000000000010103b7fe460356f0d94ff2bb085ed1",
        "6157ae327b7769f2823ca829077110f05fb4a502010000000000000000010103",
        "3b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027",
        "0102000000000000000001010223702a648232f2d00713de9289753c2fbd4c4e",
        "fa7e1e33905e3723a412b20aea02020000000000000000010102000000000000",
        "0000000000000000000000000000000000000000000000000000000000000100",
        "000001cb05862aec3a89bd73c5e2d10a61d6483d945c72036bdf62dd880a9ff7",
        "d4d6f0010100000001",
    );
    /// Spec 25 Vector 55's signature field.
    const V55_SIGNATURE_FIELD: &str = concat!(
        "9a4a671c018b358aaa38ed03679599a92742c2ffeec6cb80f424aa13fce42f2d",
        "28ac61a8ca9508812ab4ed13df39f771899b4ccc39da65adfa12c2d5ea80465f",
        "a50bb861091e32b49a4ab915f92ffa4e31ebb3005d43512ec91009beb3c37d08",
        "05d20bb0c46e4550264e24080515691d128cafe9f42429c2cce43bd63a2aec38",
    );

    fn unit(preimage_hex: &str, signature_hex: &str) -> Vec<u8> {
        let preimage = hex::decode(preimage_hex).unwrap();
        let mut unit = u32::try_from(preimage.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        unit.extend_from_slice(&preimage);
        unit.extend_from_slice(&hex::decode(signature_hex).unwrap());
        unit
    }

    /// Vector 41 followed by the unit, validated as one chain.
    fn on_v41(successor: &[u8]) -> (ValidatedChain, usize) {
        let identifier = scp_did::Identifier::from_bytes(
            hex::decode(V41_IDENTIFIER).unwrap().try_into().unwrap(),
        );
        let v41 = unit(V41_PREIMAGE, V41_SIGNATURE);
        let units: [&[u8]; 2] = [&v41, successor];
        let validation = validate_entry(&identifier, &units);
        assert!(
            validation.discarded.is_empty(),
            "{:?}",
            validation.discarded
        );
        let chain = match &validation.verdict {
            EntryVerdict::Valid { chains } => chains.single().cloned(),
            EntryVerdict::InceptionInvalid { .. } | EntryVerdict::NoInception => None,
        };
        (chain.expect("one valid chain"), v41.len())
    }

    #[test]
    fn vector_54_revealing_event_is_root_cosigned() {
        let v54 = unit(V54_PREIMAGE, V54_SIGNATURE_FIELD);
        let (chain, v41_len) = on_v41(&v54);
        let events: Vec<_> = chain.events().collect();
        assert_eq!(events.len(), 2);
        assert!(
            !events[0].reveal_root_cosigned,
            "the inception has no predecessor"
        );
        assert_eq!(events[0].unit.len(), v41_len);
        assert_eq!(events[1].kind, EventKind::RootRecovery);
        assert!(events[1].reveal_root_cosigned);
        assert_eq!(events[1].unit, v54.as_slice());
    }

    #[test]
    fn vector_55_lost_recovery_is_not_root_cosigned() {
        let v55 = unit(V55_PREIMAGE, V55_SIGNATURE_FIELD);
        let (chain, _) = on_v41(&v55);
        let events: Vec<_> = chain.events().collect();
        assert_eq!(events[1].kind, EventKind::RootRecovery);
        assert!(!events[1].reveal_root_cosigned);
        assert_eq!(events[1].unit, v55.as_slice());
    }

    #[test]
    fn latest_root_recovery_at_names_the_recovery_event() {
        let v54 = unit(V54_PREIMAGE, V54_SIGNATURE_FIELD);
        let (chain, _) = on_v41(&v54);
        let digest = chain.head_digest();
        assert_eq!(
            chain.latest_root_recovery_at(),
            Some(RootRecoveryAt {
                sequence: 1,
                digest
            })
        );
        let v41 = chain.prefix(0).unwrap();
        assert_eq!(v41.latest_root_recovery_at(), None);
    }

    #[test]
    fn shared_prefix_len_reads_digests() {
        let (v54, _) = on_v41(&unit(V54_PREIMAGE, V54_SIGNATURE_FIELD));
        let (v55, _) = on_v41(&unit(V55_PREIMAGE, V55_SIGNATURE_FIELD));
        assert_eq!(v54.shared_prefix_len(&v55), 1);
        assert_eq!(v54.shared_prefix_len(&v54), 2);
        let v41 = v54.prefix(0).unwrap();
        assert_eq!(v41.shared_prefix_len(&v55), 1);
        assert_eq!(v55.shared_prefix_len(&v41), 1);
        assert_eq!(v41.len(), 1);
        assert_eq!(v54.len(), 2);
    }
}
