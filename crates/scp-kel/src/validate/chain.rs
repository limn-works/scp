//! [`ValidatedChain`]: a chain every event of which passed R3's check order
//! from the inception (§9.7.4.2), and the only way to hold one.

use std::collections::BTreeMap;
use std::sync::Arc;

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::key_id::SigningPublicKey;
use scp_did::{EntryRole, Identifier, KeyCondition, StandingCommitment};

use super::change::ValidatedChange;
use super::check::{Accepted, Signing, check_successor};
use super::defect::Discarded;
use super::verdicts::Strict;
use crate::preimage::commitment_of;
use crate::{EventKind, InstalledRootSet, KeyStateSnapshot, StandingRootDeclaration};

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedKeys {
    /// The one `Current` `#active` key, as the event that installed it
    /// carried it in field 13.
    pub(super) active: CompositePublicKey,
    /// The count of `Current` `RootMember` entries.
    pub(super) root_count: u32,
}

/// What an earlier event listed a signing key's `key_id` as (§9.7.4.2
/// **Installation**: "A key or a host wrapping key enters a chain once").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListedKey {
    /// A key, installed in this role, a `Host` role with the
    /// `host_wrap_key_id` listed beside it at installation. R3 discards a
    /// later snapshot that lists the key in another role ("a key listed in a
    /// role other than the one it was installed in") or with another wrap key
    /// ("a `Host` entry whose `host_wrap_key_id` differs from the one listed
    /// when its key was installed").
    Key(EntryRole),
    /// A next-set key a reveal revealed.
    Revealed,
}

/// One signing key an event of the chain listed: what it was listed as, the
/// first listing position, and its public key, read from the field 13 that
/// installed it or from the field 8 that revealed it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ListedSigningKey {
    listed: ListedKey,
    position: u64,
    key: SigningPublicKey,
}

/// Every key an event of the chain listed, each at the first listing
/// position, in the three spaces the rules compare within (§9.7.4.2
/// **Installation**): signing keys by `key_id`, host wrapping keys by
/// `host_wrap_key_id`, and device wrapping keys by `wrapping_key_id`. "A
/// signing key and a wrapping key are keys of different algorithms, so no
/// rule compares one with the other." The signing keys are kept again by
/// their commitment, which commitment freshness reads (**Commitment
/// freshness**).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ListedKeys {
    signing: BTreeMap<[u8; 32], ListedSigningKey>,
    wraps: BTreeMap<[u8; 32], u64>,
    devices: BTreeMap<[u8; 32], u64>,
    by_commitment: BTreeMap<[u8; 32], (ListedKey, u64)>,
}

impl ListedKeys {
    fn record_signing(&mut self, key: &SigningPublicKey, listed: ListedKey, position: u64) {
        self.signing
            .entry(*key.key_id().as_bytes())
            .or_insert_with(|| ListedSigningKey {
                listed,
                position,
                key: key.clone(),
            });
        self.by_commitment
            .entry(commitment_of(key.as_bytes()))
            .or_insert((listed, position));
    }

    /// The keys events through `position` listed, for the chain's prefix.
    fn through(&self, position: u64) -> Self {
        Self {
            signing: filter_positions(&self.signing, position, |listed| listed.position),
            wraps: filter_positions(&self.wraps, position, |at| *at),
            devices: filter_positions(&self.devices, position, |at| *at),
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
    pub(super) resolved: &'c ResolvedKeys,
}

impl<'c> StandingState<'c> {
    fn of(event: &'c ChainEvent) -> Self {
        Self {
            digest: event.digest,
            sequence: event.sequence,
            snapshot: &event.snapshot,
            commitment: &event.commitment,
            resolved: &event.resolved,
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
    /// Every key an event listed: each installed signing key with its
    /// public key, each installed `Host` entry's `host_wrap_key_id`, each
    /// installed `Device` entry's `wrapping_key_id`, and each revealed key. A
    /// host key keeps its installed wrapping key (R3), so these are every
    /// wrapping key the chain has listed. Every public key a later event's
    /// snapshot names by `key_id` is here, so replay (R8) reads a key entry's
    /// `public_key` from the one event that carried it.
    keys: ListedKeys,
    /// Every commitment an event fixed, at the first fixing position.
    fixed: BTreeMap<[u8; 32], u64>,
    /// Every key an event dropped `Compromised{from}`, by `key_id`: `from`
    /// and the dropping event's position. A key list names a dropped key
    /// only in the event that drops it (R8), so this is the one place a
    /// reader finds the entry once later events stand above it.
    compromised: BTreeMap<[u8; 32], (u64, u64)>,
    /// Every key an event dropped, in any condition other than `Current`,
    /// by `key_id`, and the dropping event's position. A key list names a
    /// dropped key only in the event that drops it (R8), and a key's drop is
    /// final in every role (§9.7.4.2 **Installation**), so each key has one.
    dropped: BTreeMap<[u8; 32], u64>,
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
                keys: ListedKeys::default(),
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
        let keys = &mut self.state.keys;
        for (entry, verified) in &accepted.installed {
            if let Some(verified) = verified {
                keys.record_signing(verified.key(), ListedKey::Key(entry.role), position);
            } else {
                keys.devices.entry(entry.key_id).or_insert(position);
            }
            if let Some(wrap) = entry.role.wrap_key_id() {
                keys.wraps.entry(wrap).or_insert(position);
            }
        }
        for key in &accepted.revealed {
            keys.record_signing(
                &SigningPublicKey::SlhDsaSha2_192s(*key),
                ListedKey::Revealed,
                position,
            );
        }
        for commitment in &accepted.fixed {
            self.state.fixed.entry(*commitment).or_insert(position);
        }
        for entry in &accepted.effect.dropped_keys {
            self.state.dropped.entry(entry.key_id).or_insert(position);
            if entry.condition == KeyCondition::Compromised {
                self.state
                    .compromised
                    .entry(entry.key_id)
                    .or_insert((entry.compromised_from, position));
            }
        }
    }

    /// The `from` of the `Compromised` entry an event of the chain lists for
    /// the key whose `key_id` is `key_id`, wherever on the chain that event
    /// sits (`09-security-model.md` §9.7.1, "The class reads that entry
    /// wherever on the chain it sits"), or `None` when no event drops that
    /// key `Compromised`. One map lookup, whatever the chain's length.
    #[must_use]
    pub fn compromised_from(&self, key_id: &[u8; 32]) -> Option<u64> {
        self.state.compromised.get(key_id).map(|(from, _)| *from)
    }

    /// Whether the event at `position` is the event of the chain that drops
    /// the key whose `key_id` is `key_id` from `Current`: the state-carrying
    /// event whose key list first names it in another condition (§9.7.4.2
    /// R8). An event that carries no key list, such as a
    /// `CommitmentRollover`, drops no key. One map lookup, whatever the
    /// chain's length.
    #[must_use]
    pub(crate) fn drops_at(&self, key_id: &[u8; 32], position: u64) -> bool {
        self.state.dropped.get(key_id) == Some(&position)
    }

    /// The position of the event of the chain that drops the key whose
    /// `key_id` is `key_id`, in a condition other than `Current`, when that
    /// position is above `after`; `None` otherwise, `after` at or past the
    /// head included. A key list names a dropped key only in the event that
    /// drops it (§9.7.4.2 R8), so that event is the first one that lists the
    /// key other than `Current`. One map lookup, whatever the chain's length.
    #[must_use]
    pub(crate) fn first_drop_after(&self, key_id: &[u8; 32], after: u64) -> Option<u64> {
        self.state
            .dropped
            .get(key_id)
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

    /// What an event of the chain listed the signing key whose `key_id` is
    /// `key_id` as.
    pub(super) fn listed_signing(&self, key_id: &[u8; 32]) -> Option<ListedKey> {
        self.state
            .keys
            .signing
            .get(key_id)
            .map(|listed| listed.listed)
    }

    /// The public key of the signing key whose `key_id` is `key_id`, as the
    /// event of the chain that installed or revealed it carried it.
    pub(super) fn signing_key(&self, key_id: &[u8; 32]) -> Option<&SigningPublicKey> {
        self.state
            .keys
            .signing
            .get(key_id)
            .map(|listed| &listed.key)
    }

    /// Whether an event of the chain listed `wrap_key_id` as a `Host`
    /// entry's `host_wrap_key_id`.
    pub(super) fn listed_wrap(&self, wrap_key_id: &[u8; 32]) -> bool {
        self.state.keys.wraps.contains_key(wrap_key_id)
    }

    /// Whether an event of the chain listed `key_id` as a `Device` entry's
    /// `wrapping_key_id`.
    pub(super) fn listed_device(&self, key_id: &[u8; 32]) -> bool {
        self.state.keys.devices.contains_key(key_id)
    }

    /// What an event of the chain listed the signing key whose commitment,
    /// the commitment construction over its encoding, is `commitment` as.
    pub(super) fn listed_commitment(&self, commitment: &[u8; 32]) -> Option<ListedKey> {
        self.state
            .keys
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
                keys: self.state.keys.through(position),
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
fn filter_positions<K: Ord + Copy, V: Clone>(
    map: &BTreeMap<K, V>,
    position: u64,
    at: impl Fn(&V) -> u64,
) -> BTreeMap<K, V> {
    map.iter()
        .filter(|(_, value)| at(value) <= position)
        .map(|(key, value)| (*key, value.clone()))
        .collect()
}
