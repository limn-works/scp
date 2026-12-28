//! The verifier record: what one verifier holds for one identifier it
//! resolves, in one store value (`03-identity.md` §3.10.4, §3.10.13;
//! `09-security-model.md` §9.7.4.2 R9, R14, §9.7.4.3, §9.10.7;
//! `17-persistence-and-storage.md` §17.3).
//!
//! One value per identifier holds the retention set as raw units, the
//! verdict its basis rests on, the head provenance, the resolution instant
//! of the cached key state, the contact tier, the service-record mark with
//! the `SCPNode` URLs of the record it holds, and every branch head the
//! verifier has seen with whether a caller took its report. A put of one key
//! is the one atomic write every store offers, so R14's persist before the
//! verdict returns leaves no partial state (§17.3, "Device record").
//!
//! The decoder refuses, and never substitutes a default for, a value with
//! an unknown version, a truncated value, trailing bytes, a tag outside its
//! range, or a count past its bound.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scp_did::{Identifier, NodeUrl};
use scp_kel::constants::MAX_RETAINED_BYTES;
use scp_kel::{
    AdoptedBasis, BasisKind, PersistedBasis, PersistedRetention, PersistedSuffix,
    ResolutionVerdict, RetentionSet, TieClass,
};
use scp_platform::EncryptedStorage;
use scp_protocol::node::{HeadProvenance, ServiceRecordMark};

use crate::kel::IdentityError;

/// The format version this module writes and the one it reads.
const VERSION: u8 = 1;

/// The most entries any list of fixed-size entries in the record holds:
/// suffixes, heads, URLs and fork reports. R9 bounds what a verifier
/// retains far below it, so a count past it is a damaged value. The units
/// take no count bound, only [`MAX_HELD_UNIT_BYTES`].
const MAX_LIST: u32 = 65_536;

/// The most bytes the held units sum to (`17-persistence-and-storage.md`
/// §17.3): R9's fetch bound for the accepted chain, which one source's walk
/// served, and R9's retention bound for the divergent suffixes, each
/// `MAX_RETAINED_BYTES`. R9 sets no bound on the number of events.
const MAX_HELD_UNIT_BYTES: u64 = 2 * MAX_RETAINED_BYTES as u64;

/// The most bytes an encoded record takes (`17-persistence-and-storage.md`
/// §17.3). The record is one value, because one write commits a
/// resolution, and the SQLite backends (`SqliteStorage`, `AppleStorage`)
/// store a value as one row's BLOB under SQLite's default
/// `SQLITE_MAX_LENGTH` of 1,000,000,000 bytes, which bounds the row the
/// AES-GCM seal (a 12-byte nonce and a 16-byte tag) and the key share with
/// it. The million bytes left cover both, so a record that encodes never
/// fails the write for its size.
pub(super) const MAX_RECORD_BYTES: usize = 999_000_000;

const _: () = assert!(MAX_RECORD_BYTES + 1_000_000 <= 1_000_000_000);

/// The longest URL text the record holds.
const MAX_URL_BYTES: u16 = 2048;

/// The store key of `identifier`'s verifier record:
/// `identity/{hex identifier}/verifier`.
pub(super) fn record_key(identifier: &Identifier) -> String {
    format!("identity/{}/verifier", hex::encode(identifier.as_bytes()))
}

/// How a caller ranks a contact for the cached key state's bound
/// (`09-security-model.md` §9.10.7 item 3). An identifier whose tier no
/// caller set is [`ContactTier::Active`], the shorter bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ContactTier {
    /// A contact the caller exchanges with: the 24-hour bound.
    #[default]
    Active,
    /// A contact the caller does not: the 7-day bound.
    Inactive,
}

impl ContactTier {
    /// The age at which a cached key state or service-record copy of a
    /// contact at this tier is past its bound.
    #[must_use]
    pub const fn bound(self) -> Duration {
        match self {
            Self::Active => Duration::from_hours(24),
            Self::Inactive => Duration::from_hours(168),
        }
    }
}

/// The age past which the all-nodes-fail return refuses a cached key state,
/// whatever the tier (`03-identity.md` §3.10.4).
pub(super) const CACHED_RETURN_BOUND: Duration = Duration::from_hours(168);

/// The retention set the verifier holds, the basis its verdict names, and
/// that verdict: the last `Confirmed`, `Adopted` or `Contested`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldSet {
    pub(super) adopted: AdoptedBasis,
    pub(super) retention: PersistedRetention,
    pub(super) verdict: ResolutionVerdict,
}

impl HeldSet {
    /// The set rebuilt from its raw units against the basis its verdict
    /// names (`RetentionSet::restore`).
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the stored set does not
    /// rebuild: only a damaged store reaches it.
    pub(super) fn restore(&self, identifier: &Identifier) -> Result<RetentionSet, IdentityError> {
        RetentionSet::restore(identifier, &self.retention, self.adopted).map_err(|error| {
            tracing::error!(%error, "the held retention set does not rebuild");
            IdentityError::PersistFailed
        })
    }

    /// Whether the verdict is `Contested`.
    pub(super) const fn contested(&self) -> bool {
        matches!(self.verdict, ResolutionVerdict::Contested { .. })
    }
}

/// The held service-record mark and the `SCPNode` URLs of the record it
/// holds, read when that record was adopted, so `resolve` names the
/// identity's own nodes without re-reading the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldMark {
    pub(super) mark: ServiceRecordMark,
    pub(super) nodes: Vec<NodeUrl>,
}

/// One branch head the verifier retains beside its basis, and whether a
/// caller took its report (`09-security-model.md` §9.7.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ForkReport {
    pub(super) branch_head: [u8; 32],
    pub(super) adopted_head: [u8; 32],
    pub(super) taken: bool,
}

/// What a verifier holds for one identifier.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct VerifierRecord {
    pub(super) tier: ContactTier,
    pub(super) held: Option<HeldSet>,
    pub(super) provenance: Option<HeadProvenance>,
    /// The resolution instant of the last `Confirmed` or `Adopted` verdict.
    pub(super) resolved_at: Option<SystemTime>,
    pub(super) mark: Option<HeldMark>,
    pub(super) reports: Vec<ForkReport>,
}

impl VerifierRecord {
    /// Keeps one report per head of `heads`, the branch heads the verifier
    /// now retains beside its basis: a head already held keeps its report,
    /// a head first seen gets an untaken one, and a head no longer retained
    /// loses its report, so a head R9 evicted and a node serves again is
    /// reported again (§9.7.4.3).
    pub(super) fn reconcile_reports(&mut self, heads: &[[u8; 32]], adopted_head: [u8; 32]) {
        let reports = heads
            .iter()
            .map(|head| {
                self.reports
                    .iter()
                    .find(|report| report.branch_head == *head)
                    .copied()
                    .unwrap_or(ForkReport {
                        branch_head: *head,
                        adopted_head,
                        taken: false,
                    })
            })
            .collect();
        self.reports = reports;
    }
}

/// `identifier`'s record, or `None` where none is stored.
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] where the store fails or the value does
/// not decode.
pub(super) async fn load<S: EncryptedStorage>(
    storage: &S,
    identifier: &Identifier,
) -> Result<Option<VerifierRecord>, IdentityError> {
    let bytes = storage
        .retrieve(&record_key(identifier))
        .await
        .map_err(|error| {
            tracing::error!(%error, "the verifier record could not be read");
            IdentityError::PersistFailed
        })?;
    bytes
        .map(|bytes| {
            decode(&bytes).map_err(|Malformed(what)| {
                tracing::error!(what, "the verifier record does not decode");
                IdentityError::PersistFailed
            })
        })
        .transpose()
}

/// Writes `record` for `identifier` in one put.
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] where the store fails or a list
/// exceeds its bound.
pub(super) async fn store<S: EncryptedStorage>(
    storage: &S,
    identifier: &Identifier,
    record: &VerifierRecord,
) -> Result<(), IdentityError> {
    let bytes = encode(record).map_err(|Malformed(what)| {
        tracing::error!(what, "the verifier record exceeds a bound");
        IdentityError::PersistFailed
    })?;
    storage
        .store(&record_key(identifier), &bytes)
        .await
        .map_err(|error| {
            tracing::error!(%error, "the verifier record could not be written");
            IdentityError::PersistFailed
        })
}

/// Why bytes did not decode, or a record did not encode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Malformed(pub(super) &'static str);

// --- encoding -------------------------------------------------------------

fn count(len: usize, what: &'static str) -> Result<u32, Malformed> {
    u32::try_from(len)
        .ok()
        .filter(|n| *n <= MAX_LIST)
        .ok_or(Malformed(what))
}

fn put_instant(out: &mut Vec<u8>, at: SystemTime) -> Result<(), Malformed> {
    let since = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| Malformed("an instant before the epoch"))?;
    out.extend_from_slice(&since.as_secs().to_be_bytes());
    out.extend_from_slice(&since.subsec_nanos().to_be_bytes());
    Ok(())
}

const fn tie_tag(tie: TieClass) -> u8 {
    match tie {
        TieClass::Rank1Terminal => 0,
        TieClass::Rank2Terminal => 1,
        TieClass::Rank3Pending => 2,
    }
}

const fn kind_tag(kind: BasisKind) -> u8 {
    match kind {
        BasisKind::Accepted => 0,
        BasisKind::ContestedPrefix => 1,
    }
}

fn put_verdict(out: &mut Vec<u8>, verdict: &ResolutionVerdict) -> Result<(), Malformed> {
    match verdict {
        ResolutionVerdict::Confirmed => out.push(0),
        ResolutionVerdict::Adopted {
            head,
            baseline_decreased,
        } => {
            out.push(1);
            out.extend_from_slice(head);
            out.push(u8::from(*baseline_decreased));
        }
        ResolutionVerdict::Contested {
            tie,
            heads,
            shared_prefix_head,
            fork_position,
            residue,
        } => {
            out.push(2);
            out.push(tie_tag(*tie));
            out.extend_from_slice(&count(heads.len(), "too many tied heads")?.to_be_bytes());
            for head in heads {
                out.extend_from_slice(head);
            }
            out.extend_from_slice(shared_prefix_head);
            out.extend_from_slice(&fork_position.to_be_bytes());
            out.extend_from_slice(&residue.to_be_bytes());
        }
        ResolutionVerdict::Inconclusive { .. }
        | ResolutionVerdict::Invalid
        | ResolutionVerdict::Discarded { .. } => {
            return Err(Malformed("a verdict that changes no held set"));
        }
    }
    Ok(())
}

fn put_held(out: &mut Vec<u8>, held: &HeldSet, bound: usize) -> Result<(), Malformed> {
    let (kind, adopted_head) = match held.adopted {
        AdoptedBasis::Accepted { head } => (BasisKind::Accepted, head),
        AdoptedBasis::ContestedPrefix { head } => (BasisKind::ContestedPrefix, head),
    };
    out.push(kind_tag(kind));
    out.extend_from_slice(&adopted_head);
    let basis = &held.retention.basis;
    out.push(kind_tag(basis.kind));
    out.extend_from_slice(&basis.head);
    out.extend_from_slice(&basis.observed.to_be_bytes());
    match basis.tie_prefix {
        None => out.push(0),
        Some(prefix) => {
            out.push(1);
            out.extend_from_slice(&prefix);
        }
    }
    let units = &held.retention.units;
    let n_units = u32::try_from(units.len()).map_err(|_| Malformed("too many units"))?;
    out.extend_from_slice(&n_units.to_be_bytes());
    let mut total: u64 = 0;
    for unit in units {
        let len = u32::try_from(unit.len())
            .ok()
            .filter(|len| *len <= MAX_RETAINED_BYTES)
            .ok_or(Malformed("a unit past the retained bound"))?;
        total = total.saturating_add(u64::from(len));
        if total > MAX_HELD_UNIT_BYTES {
            return Err(Malformed("units past the held byte bound"));
        }
        if out.len().saturating_add(4).saturating_add(unit.len()) > bound {
            return Err(Malformed("the record past the stored value bound"));
        }
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(unit);
    }
    let suffixes = &held.retention.suffixes;
    out.extend_from_slice(&count(suffixes.len(), "too many suffixes")?.to_be_bytes());
    for suffix in suffixes {
        out.extend_from_slice(&suffix.head);
        out.extend_from_slice(&suffix.observed.to_be_bytes());
    }
    put_verdict(out, &held.verdict)
}

fn put_mark(out: &mut Vec<u8>, held: &HeldMark) -> Result<(), Malformed> {
    let mark = &held.mark;
    let frame = mark.frame();
    out.extend_from_slice(
        &u32::try_from(frame.len())
            .map_err(|_| Malformed("a frame past four gigabytes"))?
            .to_be_bytes(),
    );
    out.extend_from_slice(frame);
    out.extend_from_slice(mark.designated_key_id());
    put_instant(out, mark.accepted_at())?;
    out.extend_from_slice(mark.anchor_head());
    out.extend_from_slice(&mark.anchor_sequence().to_be_bytes());
    out.extend_from_slice(&count(held.nodes.len(), "too many node URLs")?.to_be_bytes());
    for url in &held.nodes {
        let text = url.as_str().as_bytes();
        let len = u16::try_from(text.len())
            .ok()
            .filter(|len| *len <= MAX_URL_BYTES)
            .ok_or(Malformed("a URL past its bound"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(text);
    }
    Ok(())
}

/// The record's bytes, format version 1:
///
/// ```text
/// 0x01 ‖ u8 tier
/// ‖ u8 has_held ‖ [held set]
/// ‖ u8 provenance (0 none, 1 FloorRead, 2 SingleNode)
/// ‖ u8 has_instant ‖ [BE64 secs ‖ BE32 nanos]
/// ‖ u8 has_mark ‖ [mark]
/// ‖ BE32 n_reports ‖ n × (branch head ‖ adopted head ‖ u8 taken)
/// ```
///
/// A record past [`MAX_RECORD_BYTES`] does not encode.
pub(super) fn encode(record: &VerifierRecord) -> Result<Vec<u8>, Malformed> {
    encode_within(record, MAX_RECORD_BYTES)
}

/// [`encode`] under `bound` encoded bytes, checked before each unit is
/// copied and once at the end.
pub(super) fn encode_within(record: &VerifierRecord, bound: usize) -> Result<Vec<u8>, Malformed> {
    let mut out = vec![
        VERSION,
        match record.tier {
            ContactTier::Active => 0,
            ContactTier::Inactive => 1,
        },
    ];
    match &record.held {
        None => out.push(0),
        Some(held) => {
            out.push(1);
            put_held(&mut out, held, bound)?;
        }
    }
    out.push(match record.provenance {
        None => 0,
        Some(HeadProvenance::FloorRead) => 1,
        Some(HeadProvenance::SingleNode) => 2,
    });
    match record.resolved_at {
        None => out.push(0),
        Some(at) => {
            out.push(1);
            put_instant(&mut out, at)?;
        }
    }
    match &record.mark {
        None => out.push(0),
        Some(mark) => {
            out.push(1);
            put_mark(&mut out, mark)?;
        }
    }
    out.extend_from_slice(&count(record.reports.len(), "too many reports")?.to_be_bytes());
    for report in &record.reports {
        out.extend_from_slice(&report.branch_head);
        out.extend_from_slice(&report.adopted_head);
        out.push(u8::from(report.taken));
    }
    if out.len() > bound {
        return Err(Malformed("the record past the stored value bound"));
    }
    Ok(out)
}

// --- decoding -------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn take(&mut self, len: usize) -> Result<&'a [u8], Malformed> {
        if self.bytes.len() < len {
            return Err(Malformed("truncated"));
        }
        let (head, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        self.take(N)?.try_into().map_err(|_| Malformed("truncated"))
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.array::<1>()?[0])
    }

    fn flag(&mut self) -> Result<bool, Malformed> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed("a flag outside 0 and 1")),
        }
    }

    fn u16(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn count(&mut self) -> Result<usize, Malformed> {
        let n = self.u32()?;
        if n > MAX_LIST {
            return Err(Malformed("a count past its bound"));
        }
        usize::try_from(n).map_err(|_| Malformed("a count past its bound"))
    }

    fn instant(&mut self) -> Result<SystemTime, Malformed> {
        let secs = self.u64()?;
        let nanos = self.u32()?;
        if nanos >= 1_000_000_000 {
            return Err(Malformed("nanoseconds past one second"));
        }
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::new(secs, nanos))
            .ok_or(Malformed("an unrepresentable instant"))
    }

    fn kind(&mut self) -> Result<BasisKind, Malformed> {
        match self.u8()? {
            0 => Ok(BasisKind::Accepted),
            1 => Ok(BasisKind::ContestedPrefix),
            _ => Err(Malformed("a basis kind outside its range")),
        }
    }

    fn verdict(&mut self) -> Result<ResolutionVerdict, Malformed> {
        match self.u8()? {
            0 => Ok(ResolutionVerdict::Confirmed),
            1 => Ok(ResolutionVerdict::Adopted {
                head: self.array()?,
                baseline_decreased: self.flag()?,
            }),
            2 => {
                let tie = match self.u8()? {
                    0 => TieClass::Rank1Terminal,
                    1 => TieClass::Rank2Terminal,
                    2 => TieClass::Rank3Pending,
                    _ => return Err(Malformed("a tie class outside its range")),
                };
                let n = self.count()?;
                let heads = (0..n)
                    .map(|_| self.array())
                    .collect::<Result<Vec<[u8; 32]>, _>>()?;
                Ok(ResolutionVerdict::Contested {
                    tie,
                    heads,
                    shared_prefix_head: self.array()?,
                    fork_position: self.u64()?,
                    residue: self.u32()?,
                })
            }
            _ => Err(Malformed("a verdict outside its range")),
        }
    }

    fn held(&mut self) -> Result<HeldSet, Malformed> {
        let adopted = match self.kind()? {
            BasisKind::Accepted => AdoptedBasis::Accepted {
                head: self.array()?,
            },
            BasisKind::ContestedPrefix => AdoptedBasis::ContestedPrefix {
                head: self.array()?,
            },
        };
        let basis = PersistedBasis {
            kind: self.kind()?,
            head: self.array()?,
            observed: self.u64()?,
            tie_prefix: if self.flag()? {
                Some(self.array()?)
            } else {
                None
            },
        };
        // No count bound: each unit's length prefix and bytes must be
        // present, so a forged count fails at the end of the value, and the
        // byte bound is the protocol's.
        let n_units = self.u32()?;
        let mut units: Vec<Arc<[u8]>> = Vec::new();
        let mut total: u64 = 0;
        for _ in 0..n_units {
            let len = self.u32()?;
            if len > MAX_RETAINED_BYTES {
                return Err(Malformed("a unit past the retained bound"));
            }
            total = total.saturating_add(u64::from(len));
            if total > MAX_HELD_UNIT_BYTES {
                return Err(Malformed("units past the held byte bound"));
            }
            let len = usize::try_from(len).map_err(|_| Malformed("a unit past its bound"))?;
            units.push(Arc::from(self.take(len)?));
        }
        let n_suffixes = self.count()?;
        let suffixes = (0..n_suffixes)
            .map(|_| {
                Ok(PersistedSuffix {
                    head: self.array()?,
                    observed: self.u64()?,
                })
            })
            .collect::<Result<Vec<_>, Malformed>>()?;
        let verdict = self.verdict()?;
        Ok(HeldSet {
            adopted,
            retention: PersistedRetention {
                basis,
                units,
                suffixes,
            },
            verdict,
        })
    }

    fn mark(&mut self) -> Result<HeldMark, Malformed> {
        let len = usize::try_from(self.u32()?).map_err(|_| Malformed("a frame past its bound"))?;
        let frame = self.take(len)?;
        let designated_key_id: [u8; 32] = self.array()?;
        let accepted_at = self.instant()?;
        let anchor_head: [u8; 32] = self.array()?;
        let anchor_sequence = self.u64()?;
        let mark = ServiceRecordMark::restore(
            frame,
            designated_key_id,
            accepted_at,
            anchor_head,
            anchor_sequence,
        )
        .map_err(|_| Malformed("the held service-record frame does not decode"))?;
        let n = self.count()?;
        let nodes = (0..n)
            .map(|_| {
                let len = self.u16()?;
                if len > MAX_URL_BYTES {
                    return Err(Malformed("a URL past its bound"));
                }
                let text = std::str::from_utf8(self.take(usize::from(len))?)
                    .map_err(|_| Malformed("a URL that is not UTF-8"))?;
                NodeUrl::new(text).map_err(|_| Malformed("a URL that does not parse"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(HeldMark { mark, nodes })
    }
}

/// The record `bytes` encode, under [`encode`]'s layout.
pub(super) fn decode(bytes: &[u8]) -> Result<VerifierRecord, Malformed> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(Malformed("the record past the stored value bound"));
    }
    let mut reader = Reader { bytes };
    if reader.u8()? != VERSION {
        return Err(Malformed("an unknown version"));
    }
    let tier = match reader.u8()? {
        0 => ContactTier::Active,
        1 => ContactTier::Inactive,
        _ => return Err(Malformed("a tier outside its range")),
    };
    let held = if reader.flag()? {
        Some(reader.held()?)
    } else {
        None
    };
    let provenance = match reader.u8()? {
        0 => None,
        1 => Some(HeadProvenance::FloorRead),
        2 => Some(HeadProvenance::SingleNode),
        _ => return Err(Malformed("a provenance outside its range")),
    };
    let resolved_at = if reader.flag()? {
        Some(reader.instant()?)
    } else {
        None
    };
    let mark = if reader.flag()? {
        Some(reader.mark()?)
    } else {
        None
    };
    let n = reader.count()?;
    let reports = (0..n)
        .map(|_| {
            Ok(ForkReport {
                branch_head: reader.array()?,
                adopted_head: reader.array()?,
                taken: reader.flag()?,
            })
        })
        .collect::<Result<Vec<_>, Malformed>>()?;
    if !reader.bytes.is_empty() {
        return Err(Malformed("trailing bytes"));
    }
    Ok(VerifierRecord {
        tier,
        held,
        provenance,
        resolved_at,
        mark,
        reports,
    })
}
