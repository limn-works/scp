//! What a node keeps of each retained kind (`09-security-model.md` §9.10.12,
//! "Selection: what the node keeps").
//!
//! Every selection is a function of the records stored at one routing id, in
//! admission order, their branch marks, and the key-event chains the node
//! holds, so a node recomputes it from storage on each write and keeps no
//! index beside the blob store. A branch mark is the per-operator branch
//! bound's recorded decision (§9.10.12 "Per-operator branch bound"), stored
//! with its record. Each `select_*` function returns the `blob_id`s the
//! selection keeps; the caller deletes every other retained record at that
//! routing id.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::PoisonError;

use scp_did::{EntryRole, Identifier, KeyCondition};
use scp_kel::{FrameRefusal, HoldOutcome, RetainedChain, RetainedLog, RoutingKind, routing_id};
use scp_protocol::context::genesis::MAX_OPERATORS;
use scp_protocol::node::{
    FrameEvent, KeyEventFrame, MAX_ADDRESS_BRANCHES_PER_OPERATOR, ReceivedNodeListRecord,
    ServiceRecordFrame, decode_key_event_frame, decode_service_record_frame,
};
use scp_relay_client::code;
use scp_transport::native::public_records::PublicRecordRefusal;
use scp_transport::native::storage::{
    BlobStorage, LifetimeFilter, QueryCursor, StorageError, StoredBlob,
};

/// The page a load walks a routing id in.
const LOAD_PAGE: u32 = 256;

/// `5001` for a full backend and `5000` for every other storage failure,
/// naming the operation.
pub(super) fn storage_refusal(operation: &str, err: &StorageError) -> PublicRecordRefusal {
    PublicRecordRefusal::storage(operation, err)
}

/// `5000` for a stored retained record that no longer reads as its kind. The
/// node stores only records it admitted, so this is a corrupt store, and the
/// node refuses rather than serve or select around it.
pub(super) fn corrupt(kind: &str, err: &impl std::fmt::Display) -> PublicRecordRefusal {
    tracing::warn!(kind, "a stored retained record does not decode");
    PublicRecordRefusal::internal("decoding a stored record", err)
}

/// Every retained record at `routing_id`, in admission order: the order the
/// node admitted them in, which every selection's tie-break reads as "held
/// earliest" (§9.10.12 "Held earliest is admission order"). The query reads
/// retained records only, so no TTL-bearing blob at the routing id costs the
/// load anything.
///
/// # Errors
///
/// `5000` on a storage failure or a retained record without a counter.
pub(super) async fn load_retained(
    storage: &dyn BlobStorage,
    routing_id: &[u8; 32],
) -> Result<Vec<StoredBlob>, PublicRecordRefusal> {
    let mut held = Vec::new();
    let mut cursor = QueryCursor::All;
    loop {
        let page = storage
            .query(routing_id, cursor, LifetimeFilter::Retained, LOAD_PAGE)
            .await
            .map_err(|e| storage_refusal("loading a routing id's records", &e))?;
        let Some(last) = page.last() else {
            break;
        };
        cursor = QueryCursor::After {
            since: last.stored_at,
            blob_id: last.blob_id,
        };
        let full = page.len() >= usize::try_from(LOAD_PAGE).unwrap_or(usize::MAX);
        held.extend(page);
        if !full {
            break;
        }
    }
    let mut ordered = held
        .into_iter()
        .map(|stored| {
            stored
                .lifetime
                .admission()
                .map(|admission| (admission, stored))
                .ok_or_else(|| {
                    PublicRecordRefusal::internal(
                        "loading retained records",
                        &"a retained-only query returned a TTL-bearing blob",
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    ordered.sort_unstable_by(|(a, left), (b, right)| {
        a.cmp(b).then_with(|| left.blob_id.cmp(&right.blob_id))
    });
    Ok(ordered.into_iter().map(|(_, stored)| stored).collect())
}

/// The admission counter of the next record stored at a routing id holding
/// `held`: one above every counter `held` carries, or `0` (§9.10.12 "Held
/// earliest is admission order").
///
/// # Errors
///
/// `5000` once the counter would pass `i64::MAX`, the bound every backend
/// stores.
pub(super) fn next_admission(held: &[StoredBlob]) -> Result<u64, PublicRecordRefusal> {
    let next = held
        .iter()
        .filter_map(|stored| stored.lifetime.admission())
        .max()
        .map_or(Some(0), |highest| highest.checked_add(1))
        .filter(|next| i64::try_from(*next).is_ok());
    next.ok_or_else(|| {
        PublicRecordRefusal::internal(
            "assigning an admission counter",
            &"the routing id's admission counter is exhausted",
        )
    })
}

/// How many TTL-bearing blobs `routing_id` holds, counted up to `stop_at`:
/// a caller comparing against a bound reads no further than one past it.
///
/// # Errors
///
/// `5000` on a storage failure.
pub(super) async fn count_ttl(
    storage: &dyn BlobStorage,
    routing_id: &[u8; 32],
    stop_at: usize,
) -> Result<usize, PublicRecordRefusal> {
    let mut counted = 0usize;
    let mut cursor = QueryCursor::All;
    while counted < stop_at {
        let page = storage
            .query(routing_id, cursor, LifetimeFilter::Ttl, LOAD_PAGE)
            .await
            .map_err(|e| storage_refusal("counting a routing id's TTL blobs", &e))?;
        let Some(last) = page.last() else {
            break;
        };
        cursor = QueryCursor::After {
            since: last.stored_at,
            blob_id: last.blob_id,
        };
        let full = page.len() >= usize::try_from(LOAD_PAGE).unwrap_or(usize::MAX);
        counted = counted.saturating_add(page.len());
        if !full {
            break;
        }
    }
    Ok(counted)
}

// ---------------------------------------------------------------------------
// scp:did:
// ---------------------------------------------------------------------------

/// One stored key-event frame of a [`HeldLog`]: its admission counter, its
/// `blob_id`, and the event digests it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldFrame {
    pub(super) admission: u64,
    pub(super) blob_id: [u8; 32],
    pub(super) digests: Vec<[u8; 32]>,
}

/// One identifier's key-event log as the node holds it: the chains it
/// retains under §9.7.4.2 R9, built by admitting its stored frames in
/// admission order, and those frames.
///
/// The log is always the result of admitting `frames`, in order, onto an
/// empty [`RetainedLog`]: [`Self::admit_frame`] is the one path that
/// changes either, and it changes both or neither.
#[derive(Debug, Clone)]
pub(super) struct HeldLog {
    log: RetainedLog,
    frames: Vec<HeldFrame>,
}

impl HeldLog {
    /// The log of `identifier` before any frame.
    const fn empty(identifier: Identifier) -> Self {
        Self {
            log: RetainedLog::new(identifier),
            frames: Vec::new(),
        }
    }

    /// Admits `frame`, stored as `blob_id` under `admission`, onto the log,
    /// validating each of its events once against the chain it extends.
    ///
    /// # Errors
    ///
    /// The [`FrameRefusal`] the log returns; the held log is then unchanged.
    pub(super) fn admit_frame(
        &mut self,
        admission: u64,
        blob_id: [u8; 32],
        frame: &KeyEventFrame<'_>,
    ) -> Result<HoldOutcome, FrameRefusal> {
        let units: Vec<&[u8]> = frame.events().map(FrameEvent::unit).collect();
        let outcome = self.log.admit(&units)?;
        self.frames.push(HeldFrame {
            admission,
            blob_id,
            digests: frame.events().map(FrameEvent::digest).collect(),
        });
        Ok(outcome)
    }

    /// The frames the log was admitted from, in admission order.
    pub(super) fn frames(&self) -> &[HeldFrame] {
        &self.frames
    }

    /// The admission counter of the last frame admitted.
    pub(super) fn last_admission(&self) -> Option<u64> {
        self.frames.last().map(|frame| frame.admission)
    }

    /// Every chain the log retains under R9, accepted and suffix, as the
    /// store-held key state admission and selection read (`03-identity.md`
    /// §3.10.10, §9.10.12).
    pub(super) fn retained(&self) -> Vec<RetainedChain> {
        self.log.retained()
    }

    /// Whether this log's frames are the first frames of `stored`, by
    /// admission counter and `blob_id`.
    fn is_prefix_of(&self, stored: &[StoredBlob]) -> bool {
        self.frames.len() <= stored.len()
            && self.frames.iter().zip(stored).all(|(frame, blob)| {
                blob.blob_id == frame.blob_id && blob.lifetime.admission() == Some(frame.admission)
            })
    }
}

/// The replayed key-event logs of the most recently replayed identities, at
/// most `capacity` of them, oldest evicted first.
///
/// An entry is a replay of the frames it names and is used only where those
/// frames are the first frames the store holds for the identity, so a frame
/// the store gained is admitted onto it incrementally and a frame the store
/// dropped (by selection, by another process, by a reload) discards it. The
/// cache therefore never changes what a replay from storage selects; it
/// spares only the signature checks of frames already replayed.
#[derive(Debug)]
pub(super) struct LogCache {
    capacity: usize,
    entries: std::sync::Mutex<CachedLogs>,
}

#[derive(Debug, Default)]
struct CachedLogs {
    logs: HashMap<Identifier, HeldLog>,
    order: VecDeque<Identifier>,
}

impl LogCache {
    /// An empty cache of at most `capacity` logs.
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: std::sync::Mutex::new(CachedLogs::default()),
        }
    }

    fn get(&self, identifier: &Identifier) -> Option<HeldLog> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .logs
            .get(identifier)
            .cloned()
    }

    /// Caches `log` as `identifier`'s, evicting the oldest entry past the
    /// capacity. A log shorter than the one cached does not replace it.
    pub(super) fn put(&self, identifier: Identifier, log: HeldLog) {
        if self.capacity == 0 {
            return;
        }
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put(identifier, log, self.capacity);
    }
}

impl CachedLogs {
    /// Holds `log` as `identifier`'s unless a longer log is held, evicting the
    /// oldest entry past `capacity`.
    fn put(&mut self, identifier: Identifier, log: HeldLog, capacity: usize) {
        match self.logs.entry(identifier) {
            std::collections::hash_map::Entry::Occupied(mut held) => {
                if held.get().frames.len() <= log.frames.len() {
                    held.insert(log);
                }
            }
            std::collections::hash_map::Entry::Vacant(vacant) => {
                vacant.insert(log);
                self.order.push_back(identifier);
                while self.order.len() > capacity {
                    if let Some(evicted) = self.order.pop_front() {
                        self.logs.remove(&evicted);
                    }
                }
            }
        }
    }
}

/// `identifier`'s held log over `stored`, the retained records at its
/// `scp:did:` routing id in admission order: the cached log where its frames
/// are `stored`'s first frames, with only the rest admitted onto it, and a
/// replay of every stored frame otherwise. The result is cached.
///
/// Admission held each frame's predecessor before it stored the frame, so
/// admission order replays every frame onto the chain it extends.
///
/// # Errors
///
/// `5000` for a stored frame that does not decode or that the log no longer
/// admits in admission order.
pub(super) fn held_log_from(
    logs: &LogCache,
    identifier: &Identifier,
    stored: &[StoredBlob],
) -> Result<HeldLog, PublicRecordRefusal> {
    let mut held = logs
        .get(identifier)
        .filter(|cached| cached.is_prefix_of(stored))
        .unwrap_or_else(|| HeldLog::empty(*identifier));
    let replayed = held.frames.len();
    if replayed == stored.len() {
        return Ok(held);
    }
    for blob in &stored[replayed..] {
        let frame = decode_key_event_frame(&blob.blob).map_err(|e| corrupt("key-event", &e))?;
        let admission = blob.lifetime.admission().ok_or_else(|| {
            PublicRecordRefusal::internal(
                "loading a held key-event log",
                &"a held key-event frame has no counter",
            )
        })?;
        // The outcome is not read: the selection reads what the log retains.
        held.admit_frame(admission, blob.blob_id, &frame)
            .map(drop)
            .map_err(|e| PublicRecordRefusal::internal("loading a held key-event log", &e))?;
    }
    logs.put(*identifier, held.clone());
    Ok(held)
}

/// `identifier`'s held log, read from the frames stored at its `scp:did:`
/// routing id ([`held_log_from`]).
///
/// # Errors
///
/// `5000` on a storage failure, a stored frame that does not decode, or a
/// stored frame the log no longer admits.
pub(super) async fn held_log(
    storage: &dyn BlobStorage,
    logs: &LogCache,
    identifier: &Identifier,
) -> Result<HeldLog, PublicRecordRefusal> {
    let stored = load_retained(storage, &routing_id(RoutingKind::KeyEvents, identifier)).await?;
    held_log_from(logs, identifier, &stored)
}

/// The node's refusal of a key-event frame the log refuses (§9.10.12, the
/// `scp:did:` row): `4040` for frame admission and a frame the retention
/// bounds keep none of, `4044` for an event R3's check order refuses,
/// `5000` where the R9 holder reaches an error.
pub(super) fn frame_refusal(refusal: &FrameRefusal) -> PublicRecordRefusal {
    let code = match refusal {
        FrameRefusal::Empty
        | FrameRefusal::Undecodable
        | FrameRefusal::FirstHeld
        | FrameRefusal::Unanchored => code::DID_RECORD_REJECTED,
        FrameRefusal::InceptionInvalid(_) | FrameRefusal::Illegal { .. } => code::KEY_EVENT_ILLEGAL,
        FrameRefusal::Hold(_) => {
            return PublicRecordRefusal::internal("holding a key-event frame", refusal);
        }
    };
    PublicRecordRefusal::new(code, refusal.to_string())
}

/// The key-event frames the did selection keeps: every frame carrying at
/// least one event of a chain the log retains, accepted or suffix.
pub(super) fn select_key_events(
    retained: &[RetainedChain],
    frames: &[HeldFrame],
) -> BTreeSet<[u8; 32]> {
    let kept: BTreeSet<[u8; 32]> = retained
        .iter()
        .flat_map(RetainedChain::event_digests)
        .collect();
    frames
        .iter()
        .filter(|frame| frame.digests.iter().any(|digest| kept.contains(digest)))
        .map(|frame| frame.blob_id)
        .collect()
}

// ---------------------------------------------------------------------------
// scp:svc:
// ---------------------------------------------------------------------------

/// The service records the svc selection keeps: per designated key, the
/// record at the highest sequence, the one held earliest on a tie
/// (`03-identity.md` §3.10.13 "last writer wins on the record's own
/// sequence"). A record that [`ServiceRecordFrame::admit`] admits under no
/// held chain is not kept; each chain designates the service key its head
/// names (§9.10.12, `03-identity.md` §3.10.13 "Who signs it").
///
/// `records` are in admission order.
pub(super) fn select_service_records(
    records: &[([u8; 32], ServiceRecordFrame)],
    chains: &[RetainedChain],
) -> BTreeSet<[u8; 32]> {
    let mut best: BTreeMap<[u8; 32], (u64, [u8; 32])> = BTreeMap::new();
    for (blob_id, record) in records {
        for chain in chains {
            let Ok(admitted) = record.admit(chain) else {
                continue;
            };
            let key = *admitted.designated_key_id();
            let wins = best
                .get(&key)
                .is_none_or(|(sequence, _)| admitted.sequence() > *sequence);
            if wins {
                best.insert(key, (admitted.sequence(), *blob_id));
            }
        }
    }
    best.into_values().map(|(_, blob_id)| blob_id).collect()
}

/// Decodes every stored service record.
///
/// # Errors
///
/// `5000` for a stored record that does not decode.
pub(super) fn decode_service_records(
    stored: &[StoredBlob],
) -> Result<Vec<([u8; 32], ServiceRecordFrame)>, PublicRecordRefusal> {
    stored
        .iter()
        .map(|blob| {
            decode_service_record_frame(&blob.blob)
                .map(|record| (blob.blob_id, record))
                .map_err(|e| corrupt("service", &e))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Per-operator branch bound (`scp:nls:`, and `scp:cad:` when it lands)
// ---------------------------------------------------------------------------

/// A branch's key: the signing operator and its host key's `key_id`.
pub(super) type BranchKey = (Identifier, [u8; 32]);

/// A record carries at most [`MAX_OPERATORS`] `record_sig`s, one bit of a
/// stored branch mark each.
const _: () = assert!(MAX_OPERATORS <= u16::BITS as usize);

/// What a selection keeps: each kept record's `blob_id` and the branch mark
/// it is kept under (bit `i` for the branch of its `i`-th `record_sig`), 0 for
/// a kind whose selection keeps no branches.
pub(super) type Kept = BTreeMap<[u8; 32], u16>;

/// `blob_ids` as a selection of a kind that keeps no branches.
pub(super) fn unbranched(blob_ids: BTreeSet<[u8; 32]>) -> Kept {
    blob_ids.into_iter().map(|blob_id| (blob_id, 0)).collect()
}

/// One record a kind holds under one signing key: a candidate for the
/// branch that key opens at the routing id (§9.10.12 "Per-operator branch
/// bound").
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BranchRecord {
    /// The operator whose host key signed.
    pub(super) operator: Identifier,
    /// The signing host key's `key_id` (§9.5): the branch's key.
    pub(super) host_key_id: [u8; 32],
    /// The record's own sequence.
    pub(super) sequence: u64,
    /// The record's admission counter (§9.10.12 "Held earliest is
    /// admission order").
    pub(super) admission: u64,
    /// The record's `blob_id`.
    pub(super) blob_id: [u8; 32],
    /// The position of the branch's `record_sig` in the record: its bit in
    /// the record's branch mark.
    pub(super) index: u8,
    /// The record digest its `record_sig`s sign (`node_list_digest` for
    /// `scp:nls:`).
    pub(super) record_digest: [u8; 32],
    /// The (operator, host key) signers of every `record_sig` the record
    /// carries.
    pub(super) signers: BTreeSet<BranchKey>,
}

impl BranchRecord {
    const fn key(&self) -> BranchKey {
        (self.operator, self.host_key_id)
    }
}

/// Whether `candidate` takes `best`'s place on their branch: a higher
/// sequence, or one sequence and one record digest with a signer set that
/// strictly contains `best`'s (§9.10.12 "Per-operator branch bound", the tie
/// rule). A party with no key can strip `record_sig`s from a frame but
/// cannot add one, so a stripped copy never takes the full frame's place.
fn displaces(candidate: &BranchRecord, best: &BranchRecord) -> bool {
    candidate.sequence > best.sequence
        || (candidate.sequence == best.sequence
            && candidate.record_digest == best.record_digest
            && candidate.signers.len() > best.signers.len()
            && candidate.signers.is_superset(&best.signers))
}

/// Whether `chain`'s head lists the key of `host_key_id` `Current` in a host
/// role.
fn host_current_at_head(chain: &RetainedChain, host_key_id: &[u8; 32]) -> bool {
    chain.key_state().keys.iter().any(|entry| {
        entry.key_id == *host_key_id
            && entry.condition == KeyCondition::Current
            && matches!(entry.role, EntryRole::Host { .. })
    })
}

/// The indices of `operator`'s retained chains at whose head `host_key_id`'s key is
/// `Current` in a host role: the chains a branch under that key counts
/// against.
pub(super) fn listing_chains(
    chains: &BTreeMap<Identifier, Vec<RetainedChain>>,
    operator: &Identifier,
    host_key_id: &[u8; 32],
) -> Vec<usize> {
    chains.get(operator).map_or_else(Vec::new, |held| {
        held.iter()
            .enumerate()
            .filter(|(_, chain)| host_current_at_head(chain, host_key_id))
            .map(|(at, _)| at)
            .collect()
    })
}

/// The records the per-operator branch bound keeps and the branches it keeps
/// each under, from `held`, the branch records of the branches the stored
/// branch marks at the routing id carry ([`held_node_list_branches`]), and
/// `arriving`, every branch record of the arriving record, with `chains` the
/// chains the node retains per operator.
///
/// Per (operator, host key), the branch's record is the one
/// [`displaces`] leaves standing when the branch's records are read in
/// admission order, the arriving record last (§9.10.12, the tie rule). A
/// branch is held exactly when a stored mark carries it, never because a
/// stored record's `record_sig` names it, so a branch the bound refused
/// stays unheld until an arriving record opens it under the bound. A held
/// branch is kept while one chain of its operator lists its host key
/// `Current` in a host role, whatever the chains count, because the bound
/// applies only to a new branch. A branch only `arriving` names is kept only
/// when one such chain counts fewer than
/// [`MAX_ADDRESS_BRANCHES_PER_OPERATOR`] branches after the held branches are
/// counted. A branch counts against each chain that lists its key, and a
/// branch no chain lists is dropped. A record is kept when one of its
/// branches keeps it, under the mark of the branches that keep it; a held
/// branch a record takes moves to that record's mark.
pub(super) fn select_branches(
    held: &[BranchRecord],
    arriving: &[BranchRecord],
    chains: &BTreeMap<Identifier, Vec<RetainedChain>>,
) -> Kept {
    let held_keys: BTreeSet<BranchKey> = held.iter().map(BranchRecord::key).collect();
    let mut in_order: Vec<&BranchRecord> = held.iter().collect();
    in_order.sort_unstable_by_key(|record| (record.admission, record.blob_id));
    let mut best: BTreeMap<BranchKey, &BranchRecord> = BTreeMap::new();
    for record in in_order.into_iter().chain(arriving) {
        let standing = best.entry(record.key()).or_insert(record);
        if displaces(record, standing) {
            *standing = record;
        }
    }
    let (held_branches, new_branches): (Vec<_>, Vec<_>) = best
        .into_iter()
        .partition(|(key, _)| held_keys.contains(key));
    let mut counts: BTreeMap<(Identifier, usize), usize> = BTreeMap::new();
    let mut kept = Kept::new();
    for (bounded, (_, record)) in held_branches
        .into_iter()
        .map(|branch| (false, branch))
        .chain(new_branches.into_iter().map(|branch| (true, branch)))
    {
        let listing = listing_chains(chains, &record.operator, &record.host_key_id);
        let room = listing.iter().any(|at| {
            counts.get(&(record.operator, *at)).copied().unwrap_or(0)
                < MAX_ADDRESS_BRANCHES_PER_OPERATOR
        });
        if listing.is_empty() || (bounded && !room) {
            continue;
        }
        for at in listing {
            *counts.entry((record.operator, at)).or_insert(0) += 1;
        }
        *kept.entry(record.blob_id).or_insert(0) |= 1 << record.index;
    }
    kept
}

// ---------------------------------------------------------------------------
// scp:nls:
// ---------------------------------------------------------------------------

/// The branch records of one node-list record: one per record signature
/// whose operator and host key a carried assignment names (§9.10.12, the
/// `scp:nls:` row). Admission refused every record holding any other
/// record signature, or one that does not verify under its own host key.
pub(super) fn node_list_branches(
    blob_id: [u8; 32],
    admission: u64,
    record: &ReceivedNodeListRecord,
) -> impl Iterator<Item = BranchRecord> + '_ {
    (0u8..)
        .zip(record.record_sigs())
        .filter(|(_, sig)| {
            record.assignments().iter().any(|assignment| {
                assignment.operator == sig.operator && assignment.host_key_id == sig.host_key_id
            })
        })
        .map(move |(index, sig)| BranchRecord {
            operator: sig.operator,
            host_key_id: sig.host_key_id,
            sequence: record.sequence(),
            admission,
            blob_id,
            index,
            record_digest: record.node_list_digest(),
            signers: record
                .record_sigs()
                .iter()
                .map(|sig| (sig.operator, sig.host_key_id))
                .collect(),
        })
}

/// The branch records of the branches the node holds at a `scp:nls:`
/// routing id: of each stored record, the branches its stored branch mark
/// carries and no other (§9.10.12 "Per-operator branch bound": a branch is
/// held exactly when a stored record carries it).
///
/// # Errors
///
/// `5000` for a stored record that does not decode or has no counter.
pub(super) fn held_node_list_branches(
    stored: &[StoredBlob],
) -> Result<Vec<BranchRecord>, PublicRecordRefusal> {
    let mut held = Vec::new();
    for blob in stored {
        let admission = blob.lifetime.admission().ok_or_else(|| {
            PublicRecordRefusal::internal(
                "decoding a stored record",
                &"a retained node-list record has no admission counter",
            )
        })?;
        let mark = blob.lifetime.branches();
        let record = ReceivedNodeListRecord::decode_frame(&blob.blob)
            .map_err(|e| corrupt("node-list", &e))?;
        held.extend(
            node_list_branches(blob.blob_id, admission, &record)
                .filter(|branch| mark & (1 << branch.index) != 0),
        );
    }
    Ok(held)
}
