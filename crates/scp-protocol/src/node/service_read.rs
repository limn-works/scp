//! The settlement of one service-record read over nodes (`03-identity.md`
//! §3.10.10, §3.10.13).
//!
//! The module performs no I/O and holds no async function, so it compiles
//! for `wasm32-unknown-unknown`. [`ServiceRecordRead::walks`] opens one
//! [`PageWalk`] per node the read queries, at
//! `SHA-256("scp:svc:" ‖ identifier)`, as one [`ServiceRecordWalks`]; the
//! caller drives each walk through its [`super::NodeListSource`] and hands
//! the walks whole to [`ServiceRecordRead::settle`], which applies
//! §3.10.13's "How a reader settles one read" over every blob they served
//! and returns the verdict with the mark the caller stores.
//!
//! On a `Contested` resolution verdict the caller passes
//! [`KeyStateBasis::Contested`]; `settle` then reads no served record and
//! moves no mark, so the caller sends no query (§3.10.13, the contested
//! paragraph).

use std::collections::{BTreeMap, HashSet};
use std::time::SystemTime;

use scp_did::{Identifier, NodeUrl};
use scp_kel::constants::FIRST_CONTACT_FLOOR;
use scp_kel::{ContestedBasis, ResolvedState, RoutingKind, SourceExhaustion, routing_id};

use super::accept::{PageWalk, SourceWalk};
use super::service::{
    ServiceRecordDecodeError, ServiceRecordFrame, ServiceRecordVerifyError, VerifiedServiceRecord,
    decode_service_record_frame,
};

/// What a service-record read returned (`03-identity.md` §3.10.10,
/// §3.10.13).
///
/// An SDK binding that exports the type MUST carry the type name and the
/// four variant names verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRecordVerdict {
    /// The record the reader verified: the read's top candidate, or, on the
    /// contested arm, the held record where it qualifies.
    Adopted {
        /// The record; `record.frame()` gives the bytes a node stores.
        record: VerifiedServiceRecord,
    },
    /// For a reader holding no mark, every record the read decoded was
    /// refused; for any reader, two candidates equivocate, the mark or the
    /// key state is of another identifier or behind the mark, or the identity
    /// is contested and the held record does not qualify.
    Rejected {
        /// The refusal §3.10.13's precedence names.
        cause: ServiceRecordRejection,
    },
    /// No record is a candidate, and the reader holds a mark (whatever the
    /// sources served) or, holding none, met the first-contact floor with
    /// nothing served.
    Absent,
    /// The reader holds no mark and could not meet the first-contact floor,
    /// or it holds no key state to verify a record under and sent no
    /// `scp:svc:` query (`03-identity.md` §3.10.10, §3.10.13).
    /// `exhausted` counts the listed URLs read to exhaustion that served a
    /// candidate, and `reached` the listed URLs that answered, neither
    /// counting a node the verifier runs.
    Inconclusive {
        /// The listed URLs read to exhaustion that served a candidate, so 0
        /// where nothing was served (`09-security-model.md` §9.7.4.2 R14's
        /// `BelowFloor.exhausted`).
        exhausted: u32,
        /// The listed URLs that answered, in the floor's unit.
        reached: u32,
    },
}

/// Why a reader refused a service record (`03-identity.md` §3.10.10,
/// §3.10.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceRecordRejection {
    /// The record carries more than `MAX_SERVICE_RECORD_ENTRIES` entries.
    TooManyEntries,
    /// The record's sequence is the maximum representable value.
    SequenceExhausted,
    /// The signature does not verify against the designated key, or the key
    /// state designates none.
    SignatureInvalid,
    /// Two records that verify at the read's top sequence carry different
    /// signed bytes, the held record counting as one.
    Equivocation,
    /// The identity's resolution returned `Contested` and the held record
    /// does not qualify under §3.10.13's contested paragraph.
    IdentityContested,
    /// The record, the mark, the key state or the walks name an identifier
    /// other than the one read.
    IdentifierMismatch,
    /// The key state's head sits below the head the reader's mark was
    /// accepted under, so the read keeps the mark and settles nothing.
    StateBehindMark,
}

impl ServiceRecordRejection {
    /// The position of a per-record refusal in §3.10.13's precedence: the
    /// read reports the highest among its refused records.
    const fn precedence(self) -> u8 {
        match self {
            Self::TooManyEntries => 0,
            Self::SequenceExhausted => 1,
            Self::IdentifierMismatch => 2,
            Self::SignatureInvalid => 3,
            Self::Equivocation | Self::IdentityContested | Self::StateBehindMark => 4,
        }
    }
}

/// The key state a read verifies under (`03-identity.md` §3.10.13).
#[derive(Debug, Clone, Copy)]
pub enum KeyStateBasis<'a> {
    /// The state a `Confirmed` or `Adopted` resolution accepted.
    Resolved(&'a ResolvedState),
    /// The shared prefix of a standing `Contested` verdict, which only
    /// `RetentionSet::contested_basis` builds.
    Contested(&'a ContestedBasis),
}

/// The record a reader holds for one identifier: its high-water mark
/// (`03-identity.md` §3.10.13).
///
/// The mark is keyed to the pair (identifier, the `key_id` the designation
/// resolved to). `anchor_head`
/// and `anchor_sequence` name the head of the `ResolvedState` the reader
/// verified the record under when it first accepted it, which the contested
/// arm tests against the shared prefix. Only [`ServiceRecordRead::settle`]
/// and [`Self::restore`] build one, so its frame always decodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecordMark {
    frame: ServiceRecordFrame,
    designated_key_id: [u8; 32],
    sequence: u64,
    accepted_at: SystemTime,
    anchor_head: [u8; 32],
    anchor_sequence: u64,
}

impl ServiceRecordMark {
    /// Rebuilds a stored mark from what [`Self::frame`],
    /// [`Self::designated_key_id`], [`Self::accepted_at`], [`Self::anchor_head`]
    /// and [`Self::anchor_sequence`] returned. The frame is decoded again and
    /// the sequence read from it; every read re-verifies the frame, so the
    /// stored key is an index and decides nothing.
    ///
    /// # Errors
    ///
    /// The decoder's [`ServiceRecordDecodeError`] where `frame` does not
    /// decode.
    pub fn restore(
        frame: &[u8],
        designated_key_id: [u8; 32],
        accepted_at: SystemTime,
        anchor_head: [u8; 32],
        anchor_sequence: u64,
    ) -> Result<Self, ServiceRecordDecodeError> {
        let decoded = decode_service_record_frame(frame)?;
        Ok(Self {
            sequence: decoded.sequence(),
            frame: decoded,
            designated_key_id,
            accepted_at,
            anchor_head,
            anchor_sequence,
        })
    }

    /// The signed frame bytes the reader holds.
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        self.frame.bytes()
    }

    /// The `key_id` of the key the record verified under when the reader
    /// accepted it: the mark's index.
    #[must_use]
    pub const fn designated_key_id(&self) -> &[u8; 32] {
        &self.designated_key_id
    }

    /// The record's own sequence: the high-water mark.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The instant the reader last accepted the record, from which the
    /// caching bound of `09-security-model.md` §9.10.7 counts.
    #[must_use]
    pub const fn accepted_at(&self) -> SystemTime {
        self.accepted_at
    }

    /// The head digest of the `ResolvedState` the record first verified
    /// under.
    #[must_use]
    pub const fn anchor_head(&self) -> &[u8; 32] {
        &self.anchor_head
    }

    /// The sequence of that head.
    #[must_use]
    pub const fn anchor_sequence(&self) -> u64 {
        self.anchor_sequence
    }

    fn accepted(record: &Candidate, resolved: &ResolvedState, now: SystemTime) -> Self {
        Self {
            frame: record.frame.clone(),
            designated_key_id: *record.verified.designated_key_id(),
            sequence: record.verified.sequence(),
            accepted_at: now,
            anchor_head: resolved.head_digest(),
            anchor_sequence: resolved.head_sequence(),
        }
    }
}

/// The nodes one service-record read of `identifier` queries, and the sets
/// the first-contact floor reads (`03-identity.md` §3.10.13).
///
/// Every field is required. A set the caller has nothing for is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecordRead {
    /// The identifier read.
    pub identifier: Identifier,
    /// The URLs of the node list the verifier accepted. The floor counts
    /// only these; a bootstrap URL that is also an entry counts as that
    /// entry.
    pub listed: HashSet<NodeUrl>,
    /// Every URL the read queries.
    pub sources: Vec<NodeUrl>,
    /// The URLs of the nodes this verifier runs, which count toward no
    /// floor.
    pub verifier_runs: HashSet<NodeUrl>,
}

/// The page walks of one service-record read, one per distinct canonical
/// URL, as [`ServiceRecordRead::walks`] opens them.
///
/// Only [`ServiceRecordRead::walks`] builds one, and
/// [`ServiceRecordRead::settle`] takes it whole, so a settlement never reads
/// two walks of one URL. It carries the identifier it was opened for, and
/// `settle` refuses walks of another identifier with
/// `Rejected{IdentifierMismatch}`. A value built any other way does not
/// compile:
///
/// ```compile_fail,E0451
/// use scp_protocol::node::service_read::ServiceRecordWalks;
/// let walks: ServiceRecordWalks<()> = ServiceRecordWalks {
///     identifier: scp_did::Identifier::ZERO,
///     walks: Vec::new(),
/// };
/// ```
///
/// and neither does a settlement over a key-event resolution's walks:
///
/// ```compile_fail,E0308
/// # use std::collections::HashSet;
/// # use std::time::SystemTime;
/// # use scp_did::Identifier;
/// use scp_protocol::node::resolve::ResolutionQuery;
/// use scp_protocol::node::service_read::{KeyStateBasis, ServiceRecordRead};
/// # fn basis() -> KeyStateBasis<'static> { unimplemented!() }
/// # let query = ResolutionQuery {
/// #     identifier: Identifier::ZERO,
/// #     listed: HashSet::new(),
/// #     fallback: Vec::new(),
/// #     own: Vec::new(),
/// #     bootstrap: Vec::new(),
/// #     verifier_runs: HashSet::new(),
/// # };
/// # let read = ServiceRecordRead {
/// #     identifier: Identifier::ZERO,
/// #     listed: HashSet::new(),
/// #     sources: Vec::new(),
/// #     verifier_runs: HashSet::new(),
/// # };
/// let walks = query.walks::<()>();
/// let _ = read.settle(walks, basis(), None, SystemTime::UNIX_EPOCH);
/// ```
#[derive(Debug)]
pub struct ServiceRecordWalks<E> {
    identifier: Identifier,
    walks: Vec<PageWalk<E>>,
}

impl<E> ServiceRecordWalks<E> {
    /// Every walk, for the caller to drive through its port, in ascending
    /// byte order of the URL text.
    pub fn sources_mut(&mut self) -> impl Iterator<Item = &mut PageWalk<E>> {
        self.walks.iter_mut()
    }
}

/// A record that passed every check, and the frame it came in.
struct Candidate {
    frame: ServiceRecordFrame,
    verified: VerifiedServiceRecord,
}

/// What the held mark is for this read: none (never held, or reset because
/// the key state designates another key), or one the key state still
/// designates, with the held record re-verified under that state.
enum Held<'m> {
    None,
    Current(&'m ServiceRecordMark, Box<VerifiedServiceRecord>),
}

impl<'m> Held<'m> {
    /// The held mark against `resolved` for a read of `identifier`. A mark of
    /// another identifier is `Err(IdentifierMismatch)`, and a state whose
    /// head sits below the mark's anchor is `Err(StateBehindMark)`, both
    /// keeping the mark. The mark resets only under a state at or past its
    /// anchor whose designated key no longer verifies the held frame;
    /// re-verifying reads that key from the state, never from the stored
    /// index.
    fn against(
        held: Option<&'m ServiceRecordMark>,
        resolved: &ResolvedState,
        identifier: &Identifier,
    ) -> Result<Self, ServiceRecordRejection> {
        let Some(mark) = held else {
            return Ok(Self::None);
        };
        if mark.frame.identifier() != *identifier {
            return Err(ServiceRecordRejection::IdentifierMismatch);
        }
        if resolved.head_sequence() < mark.anchor_sequence {
            return Err(ServiceRecordRejection::StateBehindMark);
        }
        match mark.frame.verify(resolved) {
            Ok(record) => Ok(Self::Current(mark, Box::new(record))),
            Err(ServiceRecordVerifyError::IdentifierMismatch) => {
                Err(ServiceRecordRejection::IdentifierMismatch)
            }
            Err(
                ServiceRecordVerifyError::NoDesignatedKey(_)
                | ServiceRecordVerifyError::Signature(_),
            ) => Ok(Self::None),
        }
    }
}

/// Every served blob through [`check`]: the candidates with the index of the
/// walk that served each, and the refusal furthest down the precedence.
fn sort<E>(
    walks: &[SourceWalk<E>],
    resolved: &ResolvedState,
    held_state: &Held<'_>,
) -> (Vec<(usize, Box<Candidate>)>, Option<ServiceRecordRejection>) {
    let stale_below = match held_state {
        Held::Current(mark, _) => Some(mark.sequence),
        Held::None => None,
    };
    let mut candidates = Vec::new();
    let mut refused: Option<ServiceRecordRejection> = None;
    for (source, walk) in walks.iter().enumerate() {
        for blob in &walk.blobs {
            match check(blob, resolved, stale_below) {
                Checked::Dropped | Checked::Stale => {}
                Checked::Refused(cause) => {
                    refused = Some(refused.map_or(cause, |worst| {
                        if cause.precedence() > worst.precedence() {
                            cause
                        } else {
                            worst
                        }
                    }));
                }
                Checked::Candidate(candidate) => candidates.push((source, candidate)),
            }
        }
    }
    (candidates, refused)
}

impl ServiceRecordRead {
    /// One walk per distinct canonical URL of `sources`, in ascending byte
    /// order of the URL text, each at `SHA-256("scp:svc:" ‖ identifier)`
    /// (§3.10.13 "Where the record lives") under the fetch bound every page
    /// walk takes.
    #[must_use]
    pub fn walks<E>(&self) -> ServiceRecordWalks<E> {
        let routing = routing_id(RoutingKind::ServiceRecord, &self.identifier);
        ServiceRecordWalks {
            identifier: self.identifier,
            walks: distinct(self.sources.iter())
                .into_iter()
                .map(|url| PageWalk::new(url, routing))
                .collect(),
        }
    }

    /// Settles the read over what `walks` served, under `basis`, against the
    /// mark `held`, at the instant `now` (§3.10.13 "How a reader settles one
    /// read", and its contested paragraph). Returns the verdict and the mark
    /// the caller stores in place of `held`.
    #[must_use]
    pub fn settle<E>(
        &self,
        walks: ServiceRecordWalks<E>,
        basis: KeyStateBasis<'_>,
        held: Option<&ServiceRecordMark>,
        now: SystemTime,
    ) -> (ServiceRecordVerdict, Option<ServiceRecordMark>) {
        if walks.identifier != self.identifier {
            return (
                rejected(ServiceRecordRejection::IdentifierMismatch),
                held.cloned(),
            );
        }
        match basis {
            KeyStateBasis::Contested(prefix) => (self.contested(prefix, held), held.cloned()),
            KeyStateBasis::Resolved(resolved) => self.resolved(walks, resolved, held, now),
        }
    }

    /// The contested arm: the held record where it qualifies, and nothing a
    /// node served.
    fn contested(
        &self,
        prefix: &ContestedBasis,
        held: Option<&ServiceRecordMark>,
    ) -> ServiceRecordVerdict {
        if *prefix.identifier() != self.identifier {
            return rejected(ServiceRecordRejection::IdentifierMismatch);
        }
        let Some(mark) = held else {
            return rejected(ServiceRecordRejection::IdentityContested);
        };
        match mark.frame.verify_contested(prefix) {
            Err(ServiceRecordVerifyError::IdentifierMismatch) => {
                rejected(ServiceRecordRejection::IdentifierMismatch)
            }
            Ok(record) if prefix.contains(&mark.anchor_head, mark.anchor_sequence) => {
                ServiceRecordVerdict::Adopted { record }
            }
            Ok(_) | Err(_) => rejected(ServiceRecordRejection::IdentityContested),
        }
    }

    fn resolved<E>(
        &self,
        walks: ServiceRecordWalks<E>,
        resolved: &ResolvedState,
        held: Option<&ServiceRecordMark>,
        now: SystemTime,
    ) -> (ServiceRecordVerdict, Option<ServiceRecordMark>) {
        if *resolved.identifier() != self.identifier {
            return (
                rejected(ServiceRecordRejection::IdentifierMismatch),
                held.cloned(),
            );
        }
        let held_state = match Held::against(held, resolved, &self.identifier) {
            Ok(state) => state,
            Err(cause) => return (rejected(cause), held.cloned()),
        };
        let walks: Vec<SourceWalk<E>> = walks.walks.into_iter().map(PageWalk::finish).collect();
        let (candidates, refused) = sort(&walks, resolved, &held_state);
        let kept = match &held_state {
            Held::Current(mark, _) => Some((*mark).clone()),
            Held::None => None,
        };
        // The first candidate at the top sequence, in source order.
        let Some((_, winner)) = candidates
            .iter()
            .rev()
            .max_by_key(|(_, candidate)| candidate.verified.sequence())
        else {
            return (self.without_candidate(&walks, &held_state, refused), kept);
        };
        let top = winner.verified.sequence();
        let digest = winner.frame.signing_digest();
        let held_differs = matches!(&held_state, Held::Current(mark, _)
            if mark.sequence == top && mark.frame.signing_digest() != digest);
        let served_differs = candidates.iter().any(|(_, other)| {
            other.verified.sequence() == top && other.frame.signing_digest() != digest
        });
        if held_differs || served_differs {
            return (rejected(ServiceRecordRejection::Equivocation), kept);
        }
        match held_state {
            Held::Current(mark, record) if mark.sequence == top => {
                // The held record itself, under the state it re-verified
                // against: only the acceptance instant moves.
                let mut renewed = mark.clone();
                renewed.accepted_at = now;
                return (
                    ServiceRecordVerdict::Adopted { record: *record },
                    Some(renewed),
                );
            }
            Held::None => {
                let exhausted = self.counted(
                    candidates
                        .iter()
                        .filter_map(|(source, _)| walks.get(*source))
                        .filter(|walk| walk.exhaustion == SourceExhaustion::Exhausted)
                        .map(|walk| &walk.url),
                );
                if exhausted < FIRST_CONTACT_FLOOR {
                    return (
                        ServiceRecordVerdict::Inconclusive {
                            exhausted,
                            reached: self.reached(&walks),
                        },
                        None,
                    );
                }
            }
            Held::Current(..) => {}
        }
        let mark = ServiceRecordMark::accepted(winner, resolved, now);
        (
            ServiceRecordVerdict::Adopted {
                record: winner.verified.clone(),
            },
            Some(mark),
        )
    }

    /// The verdict of a read with no candidate. A reader holding a mark
    /// returns `Absent` whatever was refused, because one node can produce
    /// every refusal cause. A reader holding none reports the refusal the
    /// precedence names, else `Absent` where the floor's count of exhausted
    /// listed URLs is met and `Inconclusive` below it.
    fn without_candidate<E>(
        &self,
        walks: &[SourceWalk<E>],
        held_state: &Held<'_>,
        refused: Option<ServiceRecordRejection>,
    ) -> ServiceRecordVerdict {
        if let Held::Current(..) = held_state {
            return ServiceRecordVerdict::Absent;
        }
        if let Some(cause) = refused {
            return rejected(cause);
        }
        let exhausted = self.counted(
            walks
                .iter()
                .filter(|walk| walk.exhaustion == SourceExhaustion::Exhausted)
                .map(|walk| &walk.url),
        );
        if exhausted >= FIRST_CONTACT_FLOOR {
            ServiceRecordVerdict::Absent
        } else {
            ServiceRecordVerdict::Inconclusive {
                exhausted: 0,
                reached: self.reached(walks),
            }
        }
    }

    /// The listed URLs that answered a page, in the floor's unit.
    fn reached<E>(&self, walks: &[SourceWalk<E>]) -> u32 {
        self.counted(
            walks
                .iter()
                .filter(|walk| walk.answered)
                .map(|walk| &walk.url),
        )
    }

    /// The distinct URLs among `urls` that the accepted list holds and that
    /// this verifier does not run: the floor's unit.
    fn counted<'u>(&self, urls: impl Iterator<Item = &'u NodeUrl>) -> u32 {
        let urls = distinct(
            urls.filter(|url| self.listed.contains(*url) && !self.verifier_runs.contains(*url)),
        );
        u32::try_from(urls.len()).unwrap_or(u32::MAX)
    }
}

/// One blob's outcome under §3.10.13's checks, in their order. A record
/// below the mark is `Stale`: no candidate, and, because only a reader
/// holding a mark meets one and that reader's refusals report nothing, no
/// refusal either.
enum Checked {
    Dropped,
    Stale,
    Refused(ServiceRecordRejection),
    Candidate(Box<Candidate>),
}

fn check(blob: &[u8], resolved: &ResolvedState, stale_below: Option<u64>) -> Checked {
    let frame = match decode_service_record_frame(blob) {
        Ok(frame) => frame,
        Err(ServiceRecordDecodeError::TooManyEntries(_)) => {
            return Checked::Refused(ServiceRecordRejection::TooManyEntries);
        }
        Err(ServiceRecordDecodeError::SequenceExhausted) => {
            return Checked::Refused(ServiceRecordRejection::SequenceExhausted);
        }
        Err(
            ServiceRecordDecodeError::Prefix(_)
            | ServiceRecordDecodeError::Truncated
            | ServiceRecordDecodeError::FrameIdentifierMismatch
            | ServiceRecordDecodeError::CountPastEnd(_)
            | ServiceRecordDecodeError::EntryMalformed(_)
            | ServiceRecordDecodeError::TrailingBytes
            | ServiceRecordDecodeError::SignatureField(_),
        ) => return Checked::Dropped,
    };
    let verified = match frame.verify(resolved) {
        Ok(verified) => verified,
        Err(ServiceRecordVerifyError::IdentifierMismatch) => {
            return Checked::Refused(ServiceRecordRejection::IdentifierMismatch);
        }
        Err(
            ServiceRecordVerifyError::NoDesignatedKey(_) | ServiceRecordVerifyError::Signature(_),
        ) => {
            return Checked::Refused(ServiceRecordRejection::SignatureInvalid);
        }
    };
    if stale_below.is_some_and(|mark| verified.sequence() < mark) {
        return Checked::Stale;
    }
    Checked::Candidate(Box::new(Candidate { frame, verified }))
}

const fn rejected(cause: ServiceRecordRejection) -> ServiceRecordVerdict {
    ServiceRecordVerdict::Rejected { cause }
}

/// Each URL once, in ascending byte order of its canonical text.
fn distinct<'u>(urls: impl Iterator<Item = &'u NodeUrl>) -> Vec<NodeUrl> {
    let mut by_text: BTreeMap<&str, &NodeUrl> = BTreeMap::new();
    for url in urls {
        by_text.entry(url.as_str()).or_insert(url);
    }
    by_text.into_values().cloned().collect()
}

#[cfg(test)]
mod tests;
