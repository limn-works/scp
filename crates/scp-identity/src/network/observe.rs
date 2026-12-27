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

use scp_did::Identifier;
use scp_kel::constants::HELD_HEAD_MARKER_BYTES;
use scp_kel::{
    CheckStep, Discarded, EntryAdoption, EntryVerdict, EventUnit, HeldHeadMarker, InceptionDefect,
    MarkerMode, RelationError, ReplayedState, RoutingKind, SourceExhaustion, ValidatedChain,
    decode_event, replay, routing_id, validate_entry,
};
use scp_platform::EncryptedStorage;
use scp_protocol::node::{NodeListSource, PageWalk, decode_key_event_frame};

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

/// The most units the retained-log value holds.
const MAX_LOG_UNITS: u32 = 65_536;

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
pub(super) fn encode_log(
    marker: &HeldHeadMarker,
    units: &[Vec<u8>],
) -> Result<Vec<u8>, IdentityError> {
    let mut out = vec![LOG_VERSION];
    out.extend_from_slice(&marker.to_bytes());
    let n = u32::try_from(units.len())
        .ok()
        .filter(|n| *n <= MAX_LOG_UNITS)
        .ok_or(IdentityError::PersistFailed)?;
    out.extend_from_slice(&n.to_be_bytes());
    for unit in units {
        let len = u32::try_from(unit.len()).map_err(|_| IdentityError::PersistFailed)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(unit);
    }
    Ok(out)
}

/// The marker and units a stored value holds, refusing an unknown version,
/// a truncated value, trailing bytes and a count past its bound.
fn decode_log(bytes: &[u8]) -> Option<(HeldHeadMarker, Vec<Vec<u8>>)> {
    let marker_len = usize::try_from(HELD_HEAD_MARKER_BYTES).ok()?;
    let (version, rest) = bytes.split_first()?;
    if *version != LOG_VERSION || rest.len() < marker_len + 4 {
        return None;
    }
    let (marker, rest) = rest.split_at(marker_len);
    let marker = HeldHeadMarker::from_bytes(marker).ok()?;
    let (n, mut rest) = rest.split_at(4);
    let n = u32::from_be_bytes(n.try_into().ok()?);
    if n > MAX_LOG_UNITS {
        return None;
    }
    let mut units = Vec::new();
    for _ in 0..n {
        if rest.len() < 4 {
            return None;
        }
        let (len, tail) = rest.split_at(4);
        let len = usize::try_from(u32::from_be_bytes(len.try_into().ok()?)).ok()?;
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
/// own unit it discards. Where the units hold more than one valid chain,
/// the chain with the highest head sequence, then the lowest head digest.
///
/// # Errors
///
/// [`IdentityError::IllegalKeyEvent`] where no unit is a valid inception
/// of `identifier`: at the inception's failing step, and at
/// [`CheckStep::Unit`] where none recomputes to it.
fn own_chain(
    identifier: &Identifier,
    units: &[&[u8]],
) -> Result<(ValidatedChain, Vec<DiscardedOwnEvent>), IdentityError> {
    let validation = validate_entry(identifier, units);
    let discards = validation
        .discarded
        .iter()
        .map(|discarded| discarded_own(units, discarded))
        .collect();
    match validation.verdict {
        EntryVerdict::Valid { chains } => {
            let chain = chains
                .iter()
                .max_by(|a, b| {
                    a.head_sequence()
                        .cmp(&b.head_sequence())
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

/// A chain's units, inception first.
fn units_of_chain(chain: &ValidatedChain) -> Vec<Vec<u8>> {
    chain.units().map(|(_, unit)| unit.to_vec()).collect()
}

/// The event units every key-event frame among `blobs` carries for
/// `identifier`, in served order (§3.10.4 step 3(a)).
fn served_units(identifier: &Identifier, blobs: &[Vec<u8>]) -> Vec<Vec<u8>> {
    blobs
        .iter()
        .filter_map(|blob| decode_key_event_frame(blob).ok())
        .filter(|frame| frame.identifier() == *identifier)
        .flat_map(|frame| {
            frame
                .events()
                .map(|event| event.unit().to_vec())
                .collect::<Vec<_>>()
        })
        .collect()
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
        let (chain, discarded) = own_chain(identifier, &refs)?;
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
    /// `retained` is the controller's own retained log as raw units. R3's
    /// check order runs over it first: each unit it discards is a
    /// [`DiscardedOwnEvent`], and the pass reads the valid chain it leaves.
    /// Each entry of the publication set (the identity's own nodes and the
    /// fallback set over them) is walked at once. An entry that answered
    /// nothing is `Unreachable`, one the walk did not read to exhaustion is
    /// `Unexhausted`, and each other entry yields one observation per chain
    /// it served. An observation is alerted where its relation is
    /// `Diverged` or `Extending(Withheld)`, and where the entry served a
    /// unit R3 discards or frames that chain to nothing. Entries are read in
    /// ascending URL order, and each entry's adoption (R10, "One entry
    /// adopts at most one chain") moves the chain later entries are read
    /// against. A `Contested` adoption adopts nothing.
    ///
    /// The pass then writes the retained log and the marker in one store
    /// write: the adopted chain and a marker at its head where the pass
    /// adopted one; otherwise the valid chain, with the stored marker moved
    /// to its head where the chain contains the marked head, kept where it
    /// does not, and written at its head where none was stored.
    ///
    /// # Errors
    ///
    /// [`IdentityError::IllegalKeyEvent`] where `retained` holds no valid
    /// inception of `identifier`, and [`IdentityError::PersistFailed`]
    /// where the verifier record or the retained log cannot be read or
    /// written.
    pub(super) async fn observe_pass(
        &self,
        identifier: &Identifier,
        retained: &[Vec<u8>],
    ) -> Result<SelfObservation, IdentityError> {
        let refs: Vec<&[u8]> = retained.iter().map(Vec::as_slice).collect();
        let (mut own, discarded_own) = own_chain(identifier, &refs)?;
        let authored: Vec<[u8; 32]> = own.event_digests().collect();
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
        let mut adopted = false;
        let mut entries = Vec::with_capacity(walks.len());
        for walk in walks {
            let walk = walk.finish();
            let entry = walk.url.as_str().to_owned();
            if !walk.answered {
                tracing::warn!(entry, "an entry of the publication set answered nothing");
                entries.push(EntryObservation {
                    entry,
                    reach: EntryReach::Unreachable,
                });
                continue;
            }
            if walk.exhaustion != SourceExhaustion::Exhausted {
                tracing::warn!(
                    entry,
                    "an entry of the publication set was not read to exhaustion"
                );
                entries.push(EntryObservation {
                    entry,
                    reach: EntryReach::Unexhausted,
                });
                continue;
            }
            let served = served_units(identifier, &walk.blobs);
            let served_refs: Vec<&[u8]> = served.iter().map(Vec::as_slice).collect();
            let relations = scp_kel::classify_relation(&own, &served_refs, &authored)
                .map_err(|error| relation_fault(&error))?;
            let damaged = !relations.discarded().is_empty();
            let observations: Vec<ChainObservation> = relations
                .readings()
                .iter()
                .map(|reading| {
                    let relation = reading.relation();
                    let alerted = damaged
                        || match relation {
                            ChainRelation::Diverged
                            | ChainRelation::Extending(ExtendingAct::Withheld) => true,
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
            match relations.adoption() {
                EntryAdoption::Adopt(chain) => {
                    own = chain.clone();
                    adopted = true;
                }
                EntryAdoption::Contested { .. } => {
                    tracing::warn!(entry, "the entry's chains tie the own log; adopting none");
                }
                EntryAdoption::Keep => {}
            }
            entries.push(EntryObservation {
                entry,
                reach: EntryReach::Answered(observations),
            });
        }
        for discarded in &discarded_own {
            tracing::warn!(
                sequence = discarded.sequence,
                stage = ?discarded.stage,
                "an own event of the retained log is discarded"
            );
        }
        self.persist_log(identifier, &own, adopted).await?;
        Ok(SelfObservation {
            entries,
            discarded_own,
        })
    }

    /// Writes `own` and the marker R10's marker clause leaves after the
    /// pass, in one store write.
    async fn persist_log(
        &self,
        identifier: &Identifier,
        own: &ValidatedChain,
        adopted: bool,
    ) -> Result<(), IdentityError> {
        let _one = self.records.lock().await;
        let stored = self.load_log(identifier).await?.map(|(marker, _)| marker);
        let marker = match stored {
            Some(marker)
                if !adopted
                    && !own
                        .event_digests()
                        .any(|digest| digest == marker.event_digest()) =>
            {
                marker
            }
            Some(_) | None => HeldHeadMarker::adopt(own, MarkerMode::Any),
        };
        let bytes = encode_log(&marker, &units_of_chain(own))?;
        self.storage
            .store(&log_key(identifier), &bytes)
            .await
            .map_err(|error| {
                tracing::error!(%error, "the retained log could not be written");
                IdentityError::PersistFailed
            })
    }
}
