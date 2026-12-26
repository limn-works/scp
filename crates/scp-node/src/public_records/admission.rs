//! How a node admits each retained kind (`09-security-model.md` §9.10.12,
//! "What a node admits, keeps and serves, per kind").
//!
//! Each `admit_*` function runs its kind's admission rule over the arriving
//! record and the records and chains the node holds, then computes the
//! kind's selection over the held records and the arriving one. It returns
//! that selection as a [`Selection`]; the caller stores the arriving record
//! only where the selection keeps it, and deletes every held record the
//! selection drops.

use std::collections::{BTreeMap, BTreeSet};

use scp_did::Identifier;
use scp_kel::{HoldOutcome, RetainedChain};
use scp_protocol::node::{
    ReceivedNodeListRecord, decode_key_event_frame, decode_service_record_frame,
};
use scp_relay_client::code;
use scp_transport::native::public_records::{PublicRecordRefusal, RetainedPublish};
use scp_transport::native::storage::{BlobStorage, StoredBlob};

use super::selection::{
    HeldLog, LogCache, decode_node_lists, decode_service_records, frame_refusal, held_log,
    held_log_from, load_retained, next_admission, node_list_branches, select_branches,
    select_key_events, select_service_records,
};

/// What a kind's selection keeps at one routing id after a write.
pub(super) struct Selection {
    /// The retained records at the routing id before the write, in admission
    /// order.
    pub(super) held: Vec<StoredBlob>,
    /// The `blob_id`s the selection keeps, the arriving record's included
    /// where the selection keeps it.
    pub(super) kept: BTreeSet<[u8; 32]>,
}

/// `4040` with `msg`.
fn rejected(msg: impl Into<String>) -> PublicRecordRefusal {
    PublicRecordRefusal::new(code::DID_RECORD_REJECTED, msg)
}

/// `scp:did:` admission: §9.7.4.2 R10's frame admission (`4040`), then R3's
/// check order on every event of the frame against the chains the node
/// holds (`4044`), then R9's accepted-chain rule and suffix retention.
///
/// The frame is admitted onto the identity's held log once, incrementally:
/// [`held_log_from`] replays only the stored frames its cache lacks. The
/// returned [`HeldLog`] carries the arriving frame under the counter the
/// caller's commit gives it.
///
/// # Errors
///
/// `4040` for a frame the decoder or frame admission refuses or that the
/// retention bounds keep none of, `4044` for an illegal event, `5000` on a
/// storage failure.
pub(super) async fn admit_key_events(
    storage: &dyn BlobStorage,
    logs: &LogCache,
    publish: &RetainedPublish,
) -> Result<(Identifier, HeldLog, Selection), PublicRecordRefusal> {
    let frame = decode_key_event_frame(&publish.blob)
        .map_err(|e| rejected(format!("the key-event frame does not decode: {e}")))?;
    let identifier = frame.identifier();
    // `classify_node_record` confirmed `publish.routing_id` derives from the
    // frame's identifier, so the held frames are the records stored there.
    let stored = load_retained(storage, &publish.routing_id).await?;
    let mut held = held_log_from(logs, &identifier, &stored)?;
    let outcome = held
        .admit_frame(next_admission(&stored)?, publish.blob_id, &frame)
        .map_err(|e| frame_refusal(&e))?;
    if matches!(outcome, HoldOutcome::Refused { .. }) {
        return Err(rejected(
            "the retention bounds keep no chain the frame extends",
        ));
    }
    let kept = select_key_events(&held.retained(), held.frames());
    Ok((identifier, held, Selection { held: stored, kept }))
}

/// `scp:svc:` admission: the record verifies under the service key a chain
/// the node holds for the identity designates, and the node holds a log of
/// the identity.
///
/// # Errors
///
/// `4040` for a record that does not decode, an identity whose log the node
/// does not hold, a signature no designated key verifies, or a record the
/// selection would not keep; `5000` on a storage failure.
pub(super) async fn admit_service_record(
    storage: &dyn BlobStorage,
    logs: &LogCache,
    publish: &RetainedPublish,
) -> Result<Selection, PublicRecordRefusal> {
    let record = decode_service_record_frame(&publish.blob)
        .map_err(|e| rejected(format!("the service record does not decode: {e}")))?;
    let chains = held_log(storage, logs, &record.identifier())
        .await?
        .retained();
    if chains.is_empty() {
        return Err(rejected("this node holds no key-event log of the identity"));
    }
    if !chains.iter().any(|chain| record.admit(chain).is_ok()) {
        return Err(rejected(
            "the service record verifies under no service key a held chain designates",
        ));
    }
    let held = load_retained(storage, &publish.routing_id).await?;
    let mut records = decode_service_records(&held)?;
    records.push((publish.blob_id, record));
    let kept = select_service_records(&records, &chains);
    Ok(Selection { held, kept })
}

/// The selection at `identifier`'s service-record routing id `routing` over
/// what it holds, after the identity's held chains changed.
///
/// # Errors
///
/// `5000` on a storage failure or a stored record that does not decode.
pub(super) async fn reselect_service_records(
    storage: &dyn BlobStorage,
    logs: &LogCache,
    identifier: &Identifier,
    routing: &[u8; 32],
) -> Result<Selection, PublicRecordRefusal> {
    let held = load_retained(storage, routing).await?;
    if held.is_empty() {
        return Ok(Selection {
            held,
            kept: BTreeSet::new(),
        });
    }
    let chains = held_log(storage, logs, identifier).await?.retained();
    let kept = select_service_records(&decode_service_records(&held)?, &chains);
    Ok(Selection { held, kept })
}

/// `scp:nls:` admission (§9.10.12, the `scp:nls:` row; `09-security-model.md`
/// §9.6.3 "What a node keeps"): the frame decodes as one node-list record,
/// whose decoder checks the commitment, the operator set, the assignments'
/// operators, the URLs and the record signatures' order; each carried
/// assignment verifies under a chain the node retains for its operator; and
/// each record signature verifies under its own host key, which a carried
/// assignment names. Then the selection runs over the held records and the
/// arriving one. Every check is for availability only.
///
/// # Errors
///
/// `4040` for a frame that does not decode, an assignment whose operator's
/// log the node does not hold or that verifies under no retained chain, a
/// record signature that does not verify or that no carried assignment
/// names, and (from the caller's commit) a record the selection would not
/// keep; `5000` on a storage failure.
pub(super) async fn admit_node_list(
    storage: &dyn BlobStorage,
    logs: &LogCache,
    publish: &RetainedPublish,
) -> Result<Selection, PublicRecordRefusal> {
    let record = ReceivedNodeListRecord::decode_frame(&publish.blob)
        .map_err(|e| rejected(format!("the node-list record does not decode: {e}")))?;
    let chains = operator_chains(storage, logs, &record).await?;
    for assignment in record.assignments() {
        let held = chains
            .get(&assignment.operator)
            .filter(|held| !held.is_empty())
            .ok_or_else(|| {
                rejected("this node holds no key-event log of an assignment's operator")
            })?;
        if !held
            .iter()
            .any(|chain| assignment.verify_retained(&record, chain).is_ok())
        {
            return Err(rejected(
                "a carried assignment verifies under no chain this node retains for its operator",
            ));
        }
    }
    for sig in record.record_sigs() {
        sig.verify_own_key(&record)
            .map_err(|e| rejected(format!("a record signature does not verify: {e}")))?;
        if !record.assignments().iter().any(|assignment| {
            assignment.operator == sig.operator && assignment.host_key == sig.host_key
        }) {
            return Err(rejected(
                "a record signature's host key is one no carried assignment names",
            ));
        }
    }
    let held = load_retained(storage, &publish.routing_id).await?;
    let admission = next_admission(&held)?;
    let stored = decode_node_lists(&held)?;
    let branches: Vec<_> = stored
        .iter()
        .flat_map(|(blob_id, at, held)| node_list_branches(*blob_id, *at, held))
        .chain(node_list_branches(publish.blob_id, admission, &record))
        .collect();
    let kept = select_branches(&branches, &chains);
    Ok(Selection { held, kept })
}

/// The chains the node retains for each operator of `record`'s operator
/// set. Every record at one `scp:nls:` routing id commits to one
/// `genesis_hash`, so to one operator set, and the map covers the operators
/// of every record the selection reads.
///
/// # Errors
///
/// `5000` on a storage failure.
async fn operator_chains(
    storage: &dyn BlobStorage,
    logs: &LogCache,
    record: &ReceivedNodeListRecord,
) -> Result<BTreeMap<Identifier, Vec<RetainedChain>>, PublicRecordRefusal> {
    let mut chains = BTreeMap::new();
    for operator in record.operator_set().operators() {
        let held = held_log(storage, logs, operator).await?.retained();
        chains.insert(*operator, held);
    }
    Ok(chains)
}
