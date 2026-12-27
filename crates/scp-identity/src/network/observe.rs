//! `observe`, one self-observation pass over the publication set, and the
//! controller's retained log it adopts into (`03-identity.md` §3.10.10;
//! `09-security-model.md` §9.7.4.2 R3, R10).
//!
//! The pass reads every entry of the publication set, decides R10's
//! relation of each chain an entry served through
//! [`scp_kel::classify_relation`], adopts what an entry's adoption names,
//! and publishes nothing: the caller publishes what R10's arms name, so
//! every [`ChainObservation::republished`] is `None`. The retained log is
//! persisted as raw units with the [`HeldHeadMarker`] in one store write,
//! and every load re-validates the units through
//! [`scp_kel::validate_entry`]; no stored value is read as a validated
//! chain.

use std::collections::HashSet;

use scp_did::Identifier;
use scp_kel::constants::{HELD_HEAD_MARKER_BYTES, MAX_RETAINED_BYTES};
use scp_kel::{
    CheckStep, Discarded, EntryAdoption, EntryVerdict, EventUnit, HeldHeadMarker, InceptionDefect,
    MarkerMode, RelationError, ReplayedState, RoutingKind, SourceExhaustion, ValidatedChain,
    decode_event, replay, routing_id, validate_entry,
};
use scp_platform::EncryptedStorage;
use scp_protocol::node::{
    FrameEvent, NodeListSource, PageWalk, SourceWalk, decode_key_event_frame,
};

pub use scp_kel::{ChainRelation, ExtendingAct};

use super::NodeNetwork;
use super::resolve::{distinct, drive, fallback_excluding};
use crate::kel::IdentityError;

/// What one entry answered. Every SDK binding carries the type name and all
/// six variant names verbatim (`03-identity.md` §3.10.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryResult {
    /// The entry stored the write.
    Accepted,
    /// The entry answered ADR-004's `4020` `RATE_LIMITED`. The publisher fills
    /// the figures from what it holds: the ceiling is the
    /// `rate_limit_publish` term the entry declared, and the retry interval
    /// is the wait the publisher's own counter measured.
    Refused {
        /// The entry's declared publishes per minute.
        ceiling_per_minute: u64,
        /// The wait the publisher's counter measured.
        retry_after_seconds: u64,
    },
    /// The entry answered and named no declared term, carrying the wire
    /// code it sent (`4040`, `4044`, `4010`, `5001`, `5000`, `5002`).
    Failed {
        /// The ADR-004 code.
        code: u16,
    },
    /// The entry answered nothing.
    Unreachable,
    /// The publisher sent the entry nothing (§3.10.5).
    NotSent {
        /// Why.
        reason: NotSentReason,
    },
}

/// Why the publisher sent an entry nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotSentReason {
    /// The entry's declared `max_blob_size` admits no segment of the chain.
    SegmentTooLarge,
}

/// What one pass of the self-observation cadence observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfObservation {
    /// One per entry of the publication set, each entry exactly once.
    pub entries: Vec<EntryObservation>,
    /// Every event of the controller's own retained log that R3's check
    /// order discards. The SDK alerted on each and republishes none of them.
    pub discarded_own: Vec<DiscardedOwnEvent>,
}

/// An event of the controller's own retained log that R3's check order
/// discards (`09-security-model.md` §9.7.4.2 R10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DiscardedOwnEvent {
    /// The position the unit was read for, else its header's sequence,
    /// else its index in the retained log.
    pub sequence: u64,
    /// Absent where the unit failed before R3's step 6 computes the digest.
    pub event_digest: Option<[u8; 32]>,
    /// The step that discarded it.
    pub stage: CheckStep,
    /// Whether it is reveal-authorized.
    pub class: OwnDiscardClass,
}

/// `Reveal` where the discarded own event is reveal-authorized, so the
/// standing commitment it failed to replace still stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OwnDiscardClass {
    /// A `KeyState` or an inception.
    Change,
    /// A `CommitmentRollover` or a `RootRecovery`.
    Reveal,
}

/// What one pass observed at one entry of the publication set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryObservation {
    /// The entry's canonical URL text.
    pub entry: String,
    /// How far the pass reached it.
    pub reach: EntryReach,
}

/// How far the SDK reached one entry, and the act R10 names for each reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryReach {
    /// The entry answered nothing. The SDK alerted and published nothing.
    Unreachable,
    /// The page walk stopped before it read the entry to exhaustion. The
    /// SDK alerted, named the entry, and published nothing.
    Unexhausted,
    /// The page walk read the entry to exhaustion: one observation per
    /// chain the entry served. An empty entry, and an entry whose frames
    /// chain to nothing, each yield one observation whose `relation` is
    /// `Absent`.
    Answered(Vec<ChainObservation>),
}

/// The relation the SDK decided for one chain an answered entry served, and
/// what it did about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChainObservation {
    /// The head digest of the chain's valid prefix; absent under `Absent`.
    pub head: Option<[u8; 32]>,
    /// R10's relation.
    pub relation: ChainRelation,
    /// The entry's answer to the re-publication the relation's arm sent;
    /// `None` here, because `observe` publishes nothing.
    pub republished: Option<EntryResult>,
    /// True where R10 obliged an alert for this chain.
    pub alerted: bool,
}

/// The controller's retained log as it was last persisted, re-validated on
/// load.
///
/// It carries the units of the valid chain from the inception, the state that
/// chain replays to, the held-head marker, and every stored unit R3's check
/// order now discards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfLog {
    /// The units of the valid chain, inception first.
    pub units: Vec<Vec<u8>>,
    /// The controller's own key state.
    pub state: ReplayedState,
    /// The head the device last adopted (§9.7.4.2 R10).
    pub marker: HeldHeadMarker,
    /// Every stored unit the load discarded.
    pub discarded: Vec<DiscardedOwnEvent>,
}

/// The format version of the retained-log value.
const LOG_VERSION: u8 = 1;

/// The most bytes the retained log's units sum to: R9's fetch bound, which
/// bounds the bytes any chain the controller adopted was read in
/// (`17-persistence-and-storage.md` §17.3). R9 sets no bound on the number
/// of events.
const MAX_LOG_BYTES: u64 = MAX_RETAINED_BYTES as u64;

/// The store key of `identifier`'s retained log:
/// `identity/{hex identifier}/retained_log`.
pub(super) fn log_key(identifier: &Identifier) -> String {
    format!(
        "identity/{}/retained_log",
        hex::encode(identifier.as_bytes())
    )
}

/// The value: `0x01 ‖ marker (HELD_HEAD_MARKER_BYTES) ‖ BE32 n ‖ n × (BE32
/// len ‖ unit)`.
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] where the units sum past
/// [`MAX_LOG_BYTES`].
pub(super) fn encode_log<U: AsRef<[u8]>>(
    marker: &HeldHeadMarker,
    units: &[U],
) -> Result<Vec<u8>, IdentityError> {
    let mut out = vec![LOG_VERSION];
    out.extend_from_slice(&marker.to_bytes());
    let n = u32::try_from(units.len()).map_err(|_| IdentityError::PersistFailed)?;
    out.extend_from_slice(&n.to_be_bytes());
    let mut total: u64 = 0;
    for unit in units {
        let unit = unit.as_ref();
        let len = u32::try_from(unit.len()).map_err(|_| IdentityError::PersistFailed)?;
        total = total.saturating_add(u64::from(len));
        if total > MAX_LOG_BYTES {
            tracing::error!("the retained log is past the fetch bound; not written");
            return Err(IdentityError::PersistFailed);
        }
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(unit);
    }
    Ok(out)
}

/// The marker and units a stored value holds, refusing an unknown version,
/// a truncated value, trailing bytes and units past [`MAX_LOG_BYTES`].
pub(super) fn decode_log(bytes: &[u8]) -> Option<(HeldHeadMarker, Vec<Vec<u8>>)> {
    let marker_len = usize::try_from(HELD_HEAD_MARKER_BYTES).ok()?;
    let (version, rest) = bytes.split_first()?;
    if *version != LOG_VERSION || rest.len() < marker_len + 4 {
        return None;
    }
    let (marker, rest) = rest.split_at(marker_len);
    let marker = HeldHeadMarker::from_bytes(marker).ok()?;
    let (n, mut rest) = rest.split_at(4);
    let n = u32::from_be_bytes(n.try_into().ok()?);
    let mut units = Vec::new();
    let mut total: u64 = 0;
    for _ in 0..n {
        if rest.len() < 4 {
            return None;
        }
        let (len, tail) = rest.split_at(4);
        let len = u32::from_be_bytes(len.try_into().ok()?);
        total = total.saturating_add(u64::from(len));
        if total > MAX_LOG_BYTES {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        if tail.len() < len {
            return None;
        }
        let (unit, tail) = tail.split_at(len);
        units.push(unit.to_vec());
        rest = tail;
    }
    rest.is_empty().then_some((marker, units))
}

/// The own event `discarded` names, as R10 reports it.
fn discarded_own(units: &[&[u8]], discarded: &Discarded) -> DiscardedOwnEvent {
    let header = units
        .get(discarded.served_index())
        .and_then(|unit| match decode_event(unit, 0) {
            EventUnit::Read(read) => Some((read.header().sequence(), read.header().kind())),
            EventUnit::Unframed | EventUnit::NoSeparator | EventUnit::HeaderFailed(_) => None,
        });
    DiscardedOwnEvent {
        sequence: discarded
            .read_for()
            .or_else(|| header.map(|(sequence, _)| sequence))
            .unwrap_or_else(|| u64::try_from(discarded.served_index()).unwrap_or(u64::MAX)),
        event_digest: discarded.digest(),
        stage: discarded.stage(),
        class: if header.is_some_and(|(_, kind)| kind.is_reveal_authorized()) {
            OwnDiscardClass::Reveal
        } else {
            OwnDiscardClass::Change
        },
    }
}

/// The controller's own chain in `units` under R3's check order, and every
/// own unit it discards (`17-persistence-and-storage.md` §17.3). Where the
/// units hold more than one valid chain, the chain that holds `marker`'s
/// head; where none holds it or no marker is held, the chain with the
/// highest head sequence, then the lowest head digest, and among chains
/// holding the head the same order decides.
///
/// # Errors
///
/// [`IdentityError::IllegalKeyEvent`] where no unit is a valid inception
/// of `identifier`: at the inception's failing step, and at
/// [`CheckStep::Unit`] where none recomputes to it.
fn own_chain(
    identifier: &Identifier,
    units: &[&[u8]],
    marker: Option<&HeldHeadMarker>,
) -> Result<(ValidatedChain, Vec<DiscardedOwnEvent>), IdentityError> {
    let validation = validate_entry(identifier, units);
    let discards = validation
        .discarded
        .iter()
        .map(|discarded| discarded_own(units, discarded))
        .collect();
    match validation.verdict {
        EntryVerdict::Valid { chains } => {
            let holds_marker = |chain: &ValidatedChain| {
                marker.is_some_and(|marker| {
                    chain
                        .event_digests()
                        .any(|digest| digest == marker.event_digest())
                })
            };
            let chain = chains
                .iter()
                .max_by(|a, b| {
                    holds_marker(a)
                        .cmp(&holds_marker(b))
                        .then_with(|| a.head_sequence().cmp(&b.head_sequence()))
                        .then_with(|| b.head_digest().cmp(&a.head_digest()))
                })
                .cloned()
                .ok_or(IdentityError::IllegalKeyEvent {
                    stage: CheckStep::Unit,
                })?;
            Ok((chain, discards))
        }
        EntryVerdict::InceptionInvalid { defect } => Err(IdentityError::IllegalKeyEvent {
            stage: match defect {
                InceptionDefect::ZeroCheck(_) | InceptionDefect::Header(_) => CheckStep::Header,
                InceptionDefect::Content(_) => CheckStep::Content,
            },
        }),
        EntryVerdict::NoInception => Err(IdentityError::IllegalKeyEvent {
            stage: CheckStep::Unit,
        }),
    }
}

/// `first` then each of `then` that neither `first` nor an earlier unit of
/// `then` holds byte for byte, in one hash-set pass, so a pass reads every
/// unit the stored log holds and the caller's besides.
fn merged<'a>(first: &[&'a [u8]], then: &[&'a [u8]]) -> Vec<&'a [u8]> {
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(first.len() + then.len());
    first
        .iter()
        .chain(then)
        .copied()
        .filter(|unit| seen.insert(unit))
        .collect()
}

/// [`merged`] where the merge's units sum to at most `bound` bytes, the
/// bound the retained log holds to (§17.3 of the persistence spec), so a
/// pass refuses a union it could not retain before it validates or writes
/// anything, and the stored log stays as the last pass that wrote it left
/// it.
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] where the merge sums past `bound`.
pub(super) fn merged_within<'a>(
    first: &[&'a [u8]],
    then: &[&'a [u8]],
    bound: u64,
) -> Result<Vec<&'a [u8]>, IdentityError> {
    let units = merged(first, then);
    let total = units.iter().fold(0u64, |total, unit| {
        total.saturating_add(u64::try_from(unit.len()).unwrap_or(u64::MAX))
    });
    if total > bound {
        tracing::error!(
            total,
            bound,
            "the retained log's merge is past the fetch bound; nothing written"
        );
        return Err(IdentityError::PersistFailed);
    }
    Ok(units)
}

/// A chain's units, inception first.
fn units_of_chain(chain: &ValidatedChain) -> Vec<Vec<u8>> {
    chain.units().map(|(_, unit)| unit.to_vec()).collect()
}

/// The event units every key-event frame among `blobs` carries for
/// `identifier`, in served order (§3.10.4 step 3(a)), borrowed from the
/// walk's bytes, and whether any blob does not decode as a key-event frame
/// of `identifier`: the frame decoder refuses a whole frame for one unit
/// that fails R3's framing or separator step, so such a blob is a served
/// unit R3 discards (§3.10.10).
fn served_units<'a>(identifier: &Identifier, blobs: &'a [Vec<u8>]) -> (Vec<&'a [u8]>, bool) {
    let mut refused = false;
    let mut units = Vec::new();
    for blob in blobs {
        match decode_key_event_frame(blob) {
            Ok(frame) if frame.identifier() == *identifier => {
                units.extend(frame.events().map(FrameEvent::unit));
            }
            Ok(_) | Err(_) => refused = true,
        }
    }
    (units, refused)
}

/// What one walked entry of the publication set observed against `own`,
/// moving `own` to the chain the entry's adoption names (R10, "One entry
/// adopts at most one chain"), and whether it moved `own`. An observation
/// is alerted where its relation is `Diverged` or `Extending(Withheld)`,
/// where the chain it would adopt holds an event the controller did not
/// author, where the entry served a unit R3 discards, a blob that does not
/// decode as a key-event frame of the identity included, and where it
/// served units that chain to nothing.
fn observe_entry<E>(
    identifier: &Identifier,
    walk: &SourceWalk<E>,
    own: &mut ValidatedChain,
    authored: &[[u8; 32]],
) -> Result<(EntryObservation, bool), IdentityError> {
    let entry = walk.url.as_str().to_owned();
    if !walk.answered {
        tracing::warn!(entry, "an entry of the publication set answered nothing");
        return Ok((
            EntryObservation {
                entry,
                reach: EntryReach::Unreachable,
            },
            false,
        ));
    }
    if walk.exhaustion != SourceExhaustion::Exhausted {
        tracing::warn!(
            entry,
            "an entry of the publication set was not read to exhaustion"
        );
        return Ok((
            EntryObservation {
                entry,
                reach: EntryReach::Unexhausted,
            },
            false,
        ));
    }
    let (served, refused) = served_units(identifier, &walk.blobs);
    let relations = scp_kel::classify_relation(own, &served, authored)
        .map_err(|error| relation_fault(&error))?;
    let damaged = refused || !relations.discarded().is_empty();
    let observations: Vec<ChainObservation> = relations
        .readings()
        .iter()
        .map(|reading| {
            let relation = reading.relation();
            let alerted = damaged
                || !reading.unauthored().is_empty()
                || match relation {
                    ChainRelation::Diverged | ChainRelation::Extending(ExtendingAct::Withheld) => {
                        true
                    }
                    ChainRelation::Absent => relations.served_any_unit(),
                    ChainRelation::Identical
                    | ChainRelation::Superseded
                    | ChainRelation::Extending(ExtendingAct::Adopted) => false,
                };
            ChainObservation {
                head: reading.head(),
                relation,
                republished: None,
                alerted,
            }
        })
        .collect();
    if observations.iter().any(|observation| observation.alerted) {
        tracing::warn!(entry, "self-observation alert");
    }
    let adopted = match relations.adoption() {
        EntryAdoption::Adopt(chain) => {
            *own = chain.clone();
            true
        }
        EntryAdoption::Contested { .. } => {
            tracing::warn!(entry, "the entry's chains tie the own log; adopting none");
            false
        }
        EntryAdoption::Keep => false,
    };
    Ok((
        EntryObservation {
            entry,
            reach: EntryReach::Answered(observations),
        },
        adopted,
    ))
}

/// The marker a pass writes over `own`, its own chain after every entry,
/// and whether it is the stored marker kept unchanged (§17.3 of the
/// persistence spec; `09-security-model.md` §9.7.4.2 R10). The stored
/// marker moves along `own` where `own` holds the marked event, and to
/// `own`'s head where an entry of the pass adopted `own` and the own chain
/// the pass started from held the marked event (`adopted_from_marked`:
/// R10's extending arm, or the R6 case, each ranked against the chain
/// ending at the marked head); otherwise it holds, because "The marker
/// moves only to a head the device adopts" and the move R10's third exit
/// makes belongs to a resolution, which a pass is not. An adoption from an
/// own chain that lacked the marked event therefore moves nothing: R6
/// never ranked the adopted chain against the marked one. Every move keeps
/// the stored mode. With no marker stored, a marker with mode `Any` at
/// `own`'s head.
fn next_marker(
    stored: Option<HeldHeadMarker>,
    own: &ValidatedChain,
    adopted_from_marked: bool,
) -> (HeldHeadMarker, bool) {
    let Some(stored) = stored else {
        return (HeldHeadMarker::adopt(own, MarkerMode::Any), false);
    };
    if let Some(moved) = stored.advance(own) {
        return (moved, false);
    }
    if adopted_from_marked {
        return (HeldHeadMarker::adopt(own, stored.mode()), false);
    }
    tracing::warn!(
        sequence = stored.sequence(),
        "no valid chain holds the marked head; the marker holds until a resolution moves it"
    );
    (stored, true)
}

/// A relation fault, which valid chains of one identifier never reach,
/// reported at the check that would have refused the served chain: the
/// inception binding for a chain of another inception, the walk otherwise.
fn relation_fault(error: &RelationError) -> IdentityError {
    tracing::error!(%error, "a served chain has no relation to the own log");
    IdentityError::IllegalKeyEvent {
        stage: match error {
            RelationError::Unrelated(_) => CheckStep::InceptionBinding,
            RelationError::NoPrefixBefore { .. } | RelationError::Resolve(_) => CheckStep::Walk,
        },
    }
}

impl<S, C> NodeNetwork<S, C>
where
    S: EncryptedStorage,
    C: NodeListSource + Send + Sync,
    C::Error: Send,
{
    /// The retained log persisted for `identifier`, re-validated through
    /// R3's check order, or `None` where none is stored.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the store fails or the value
    /// does not decode, and [`IdentityError::IllegalKeyEvent`] where no
    /// stored unit is a valid inception of `identifier`.
    pub async fn retained_log(
        &self,
        identifier: &Identifier,
    ) -> Result<Option<SelfLog>, IdentityError> {
        let Some((marker, units)) = self.load_log(identifier).await? else {
            return Ok(None);
        };
        let refs: Vec<&[u8]> = units.iter().map(Vec::as_slice).collect();
        let (chain, discarded) = own_chain(identifier, &refs, Some(&marker))?;
        Ok(Some(SelfLog {
            units: units_of_chain(&chain),
            state: replay(&chain),
            marker,
            discarded,
        }))
    }

    async fn load_log(
        &self,
        identifier: &Identifier,
    ) -> Result<Option<(HeldHeadMarker, Vec<Vec<u8>>)>, IdentityError> {
        let bytes = self
            .storage
            .retrieve(&log_key(identifier))
            .await
            .map_err(|error| {
                tracing::error!(%error, "the retained log could not be read");
                IdentityError::PersistFailed
            })?;
        bytes
            .map(|bytes| {
                decode_log(&bytes).ok_or_else(|| {
                    tracing::error!("the retained log does not decode");
                    IdentityError::PersistFailed
                })
            })
            .transpose()
    }

    /// One self-observation pass (`IdentityBackend::observe`).
    ///
    /// Each entry of the publication set (the identity's own nodes and the
    /// fallback set over them) is walked at once. Then, under the
    /// identifier's record lock held until the write, the pass reads the
    /// stored retained log, which is the source of truth, merges
    /// `retained`'s units into it, and runs R3's check order over the
    /// merge: each unit it discards is a [`DiscardedOwnEvent`], and the
    /// own chain is the valid chain that holds the stored marker's head
    /// (`17-persistence-and-storage.md` §17.3). A stale or concurrent
    /// caller's units therefore never shorten the stored log.
    ///
    /// An entry that answered nothing is `Unreachable`, one the walk did
    /// not read to exhaustion is `Unexhausted`, and each other entry yields
    /// one observation per chain it served. An observation is alerted where
    /// its relation is `Diverged` or `Extending(Withheld)`, where the chain
    /// it would adopt holds an event the controller did not author
    /// ([`scp_kel::ServedChainReading::unauthored`]), where the entry
    /// served a unit R3 discards, and where it served units that chain to
    /// nothing. Entries are read in ascending URL order, and each entry's
    /// adoption (R10, "One entry adopts at most one chain") moves the chain
    /// later entries are read against. A `Contested` adoption adopts
    /// nothing.
    ///
    /// The pass then writes the own chain's units and the marker in one
    /// store write: the stored marker moved along the own chain where that
    /// chain holds the marked head ([`HeldHeadMarker::advance`]), or to the
    /// own chain's head where an entry adopted it and the own chain the
    /// pass started from held the marked head, with its mode kept in both;
    /// a marker with mode `Any` at that head where none was stored; and
    /// otherwise the stored marker unchanged, with every stored unit the
    /// own chain does not hold written back after the chain's units, so
    /// R10's third exit can run from them. Both unions, the stored units
    /// with `retained`'s and the own chain's units with the kept ones, are
    /// held to [`MAX_LOG_BYTES`] before anything is written.
    ///
    /// # Errors
    ///
    /// [`IdentityError::IllegalKeyEvent`] where the stored and the
    /// caller's units hold no valid inception of `identifier`, and
    /// [`IdentityError::PersistFailed`] where the verifier record or the
    /// retained log cannot be read or written, or a union sums past
    /// [`MAX_LOG_BYTES`].
    pub(super) async fn observe_pass(
        &self,
        identifier: &Identifier,
        retained: &[Vec<u8>],
    ) -> Result<SelfObservation, IdentityError> {
        let own_nodes = self.own_nodes(identifier).await?;
        let fallback = self
            .adopted_list()
            .map(|list| fallback_excluding(&list, &own_nodes))
            .unwrap_or_default();
        let routing = routing_id(RoutingKind::KeyEvents, identifier);
        let mut walks: Vec<PageWalk<C::Error>> = distinct(own_nodes.into_iter().chain(fallback))
            .into_iter()
            .map(|url| PageWalk::new(url, routing))
            .collect();
        drive(&self.client, walks.iter_mut().collect()).await;

        let _one = self.records.lock(identifier).await;
        let (stored_marker, stored_units) = self
            .load_log(identifier)
            .await?
            .map_or((None, Vec::new()), |(marker, units)| (Some(marker), units));
        let stored_refs: Vec<&[u8]> = stored_units.iter().map(Vec::as_slice).collect();
        let retained_refs: Vec<&[u8]> = retained.iter().map(Vec::as_slice).collect();
        let units = merged_within(&stored_refs, &retained_refs, MAX_LOG_BYTES)?;
        let (mut own, discarded_own) = own_chain(identifier, &units, stored_marker.as_ref())?;
        let authored: Vec<[u8; 32]> = own.event_digests().collect();
        // R6 ranks an adoption against this chain, so an adoption moves the
        // marker to the adopted head only where this chain held it.
        let started_marked = stored_marker
            .as_ref()
            .is_some_and(|marker| authored.contains(&marker.event_digest()));
        let mut entries = Vec::with_capacity(walks.len());
        let mut adopted = false;
        for walk in walks {
            let (entry, moved) = observe_entry(identifier, &walk.finish(), &mut own, &authored)?;
            entries.push(entry);
            adopted |= moved;
        }
        for discarded in &discarded_own {
            tracing::warn!(
                sequence = discarded.sequence,
                stage = ?discarded.stage,
                "an own event of the retained log is discarded"
            );
        }
        let own_held: Vec<_> = own.units().map(|(_, unit)| unit).collect();
        let own_units: Vec<&[u8]> = own_held.iter().map(AsRef::as_ref).collect();
        let (marker, kept) = next_marker(stored_marker, &own, adopted && started_marked);
        // A kept marker names an event its own chain lacks, and R10's third
        // exit runs from the marked chain's units, so the stored units the
        // chain does not hold stay in the log.
        let log_units = if kept {
            merged_within(&own_units, &stored_refs, MAX_LOG_BYTES)?
        } else {
            own_units
        };
        let bytes = encode_log(&marker, &log_units)?;
        self.storage
            .store(&log_key(identifier), &bytes)
            .await
            .map_err(|error| {
                tracing::error!(%error, "the retained log could not be written");
                IdentityError::PersistFailed
            })?;
        Ok(SelfObservation {
            entries,
            discarded_own,
        })
    }
}
