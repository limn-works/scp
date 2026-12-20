//! What a node keeps of each retained kind (`09-security-model.md` §9.10.12,
//! "Selection: what the node keeps").
//!
//! Every selection is a function of the records stored at one routing id, in
//! admission order, and the key-event chains the node holds, so a node
//! recomputes it from storage on each write and keeps no index beside the
//! blob store. Each `select_*`
//! function returns the `blob_id`s the selection keeps; the caller deletes
//! every other retained record at that routing id.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::PoisonError;

use scp_did::{Identifier, KeyCondition};
use scp_kel::{FrameRefusal, HoldOutcome, RetainedChain, RetainedLog, RoutingKind, routing_id};
use scp_protocol::node::{
    FrameEvent, KeyEventFrame, ServiceRecordFrame, decode_key_event_frame,
    decode_service_record_frame,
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
        let units: Vec<&[u8]> = frame.events().iter().map(FrameEvent::unit).collect();
        let outcome = self.log.admit(&units)?;
        self.frames.push(HeldFrame {
            admission,
            blob_id,
            digests: frame.events().iter().map(FrameEvent::digest).collect(),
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

/// The service keys the held chains designate: on each chain, the key its
/// head key state lists `Current` in the service-record role (§9.10.12,
/// `03-identity.md` §3.10.13 "Who signs it").
pub(super) fn designated_service_keys(chains: &[RetainedChain]) -> BTreeSet<[u8; 33]> {
    chains
        .iter()
        .flat_map(|chain| {
            let state = chain.key_state();
            let role = state.service_key_role;
            state
                .keys
                .iter()
                .filter(|entry| {
                    entry.role.kind() == role && entry.condition == KeyCondition::Current
                })
                .map(|entry| entry.key)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The service records the svc selection keeps: per designated key, the
/// record at the highest sequence, the one held earliest on a tie
/// (`03-identity.md` §3.10.13 "last writer wins on the record's own
/// sequence"). A record no held chain designates a key for is not kept.
///
/// `records` are in admission order.
pub(super) fn select_service_records(
    records: &[([u8; 32], ServiceRecordFrame)],
    designated: &BTreeSet<[u8; 33]>,
) -> BTreeSet<[u8; 32]> {
    let mut best: BTreeMap<[u8; 33], (u64, [u8; 32])> = BTreeMap::new();
    for (blob_id, record) in records {
        for key in designated {
            if record.verify(key).is_err() {
                continue;
            }
            let wins = best
                .get(key)
                .is_none_or(|(sequence, _)| record.sequence() > *sequence);
            if wins {
                best.insert(*key, (record.sequence(), *blob_id));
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
