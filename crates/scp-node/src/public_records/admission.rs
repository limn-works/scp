//! How a node admits each retained kind (`09-security-model.md` §9.10.12,
//! "What a node admits, keeps and serves, per kind").
//!
//! Each `admit_*` function runs its kind's admission rule over the arriving
//! record and the records and chains the node holds, then computes the
//! kind's selection over the held records and the arriving one. It returns
//! that selection as a [`Selection`]; the caller stores the arriving record
//! only where the selection keeps it, and deletes every held record the
//! selection drops.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::time::SystemTime;

use scp_did::Identifier;
use scp_kel::{HoldOutcome, RetainedChain};
use scp_protocol::context::HostAssignment;
use scp_protocol::context::genesis::CommittedGenesis;
use scp_protocol::crypto::anchored_key::ReadChain;
use scp_protocol::node::{
    NodeListRejection, ReceivedNodeListRecord, SignerCheck, check_own_signatures,
    decode_key_event_frame, decode_service_record_frame,
};
use scp_relay_client::code;
use scp_transport::native::public_records::{PublicRecordRefusal, RetainedPublish};
use scp_transport::native::storage::{BlobStorage, StoredBlob};

use super::selection::{
    BranchRecord, HeldLog, Kept, LogCache, corrupt, decode_service_records, frame_refusal,
    held_log, held_log_from, held_node_list_branches, listing_chains, load_retained,
    next_admission, node_list_branches, select_branches, select_key_events, select_service_records,
    unbranched,
};

/// What a kind's selection keeps at one routing id after a write.
pub(super) struct Selection {
    /// The retained records at the routing id before the write, in admission
    /// order.
    pub(super) held: Vec<StoredBlob>,
    /// The `blob_id`s the selection keeps, the arriving record's included
    /// where the selection keeps it, each with the branch mark it is kept
    /// under.
    pub(super) kept: Kept,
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
    let kept = unbranched(select_key_events(&held.retained(), held.frames()));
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
    let kept = unbranched(select_service_records(&records, &chains));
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
            kept: Kept::new(),
        });
    }
    let chains = held_log(storage, logs, identifier).await?.retained();
    let kept = unbranched(select_service_records(
        &decode_service_records(&held)?,
        &chains,
    ));
    Ok(Selection { held, kept })
}

/// Every assignment the node-list records `held` carry: the pool against
/// which step 2 decides whether an arriving assignment is its operator's
/// current one.
///
/// # Errors
///
/// `5000` for a stored record that does not decode.
fn held_assignments(held: &[StoredBlob]) -> Result<Vec<HostAssignment>, PublicRecordRefusal> {
    let mut assignments = Vec::new();
    for stored in held {
        let record = ReceivedNodeListRecord::decode_frame(&stored.blob)
            .map_err(|e| corrupt("node-list", &e))?;
        assignments.extend_from_slice(record.assignments());
    }
    Ok(assignments)
}

/// `scp:nls:` admission (§9.10.12, the `scp:nls:` row; `09-security-model.md`
/// §9.6.3 "What a node keeps"), in order of cost, so a frame a publisher
/// with no key writes costs no key-event log read, and a forged one at most
/// one. First the checks that read nothing: the frame decodes as one
/// node-list record (the decoder checks the commitment, the operator set,
/// the assignments' operators, the URLs and the record signatures' order),
/// and [`check_own_signatures`] passes. Then §9.6.3 step 2 through
/// [`SignerCheck`], the one implementation a reader also runs, fed the
/// chains this node retains for each operator it names, and the assignments
/// the records it holds at the routing id carry. Then it loads the logs of the operators of
/// the branches it holds that step 2 did not read, and the selection runs
/// over the held branches and the arriving record's.
///
/// # Errors
///
/// `4040` with the [`NodeListRejection`] a reader gives for a frame that
/// fails a check above, and for a record the selection does not keep, with
/// its cause. `5000` on a storage failure.
pub(super) async fn admit_node_list(
    storage: &dyn BlobStorage,
    logs: &LogCache,
    publish: &RetainedPublish,
) -> Result<Selection, PublicRecordRefusal> {
    let refused = |rejection: NodeListRejection| rejected(rejection.to_string());
    let record = ReceivedNodeListRecord::decode_frame(&publish.blob)
        .map_err(|e| refused(NodeListRejection::Decode(e)))?;
    check_own_signatures(&record).map_err(refused)?;
    // `classify_node_record` confirmed the routing id derives from the
    // record's own `genesis_hash`, which the decoder checked the record's
    // operator set and remainder digest commit to: the node's context is
    // the routing id's.
    let genesis = CommittedGenesis::verify(
        record.operator_set(),
        record.rest_digest(),
        record.genesis_hash(),
    )
    .map_err(|e| refused(NodeListRejection::Commitment(e)))?;
    let held = load_retained(storage, &publish.routing_id).await?;
    let pool = held_assignments(&held)?;
    let mut check = SignerCheck::begin(&record, &genesis, &pool).map_err(refused)?;
    while let Some(pending) = check.next_operator() {
        let retained = held_log(storage, logs, pending.operator())
            .await?
            .retained();
        // The node's read of a log it holds is its resolution of that log:
        // the count reads each chain fresh from the instant of this read
        // (`09-security-model.md` §9.6.3 "What a node keeps", §9.7.1).
        let read_at = SystemTime::now();
        let read = retained
            .into_iter()
            .map(|chain| ReadChain::new(chain, read_at))
            .collect();
        let now = SystemTime::now();
        check.offer(&pending, read, now).map_err(refused)?;
    }
    let accepted = check.finish().map_err(refused)?;
    let mut chains: BTreeMap<Identifier, Vec<RetainedChain>> = accepted
        .into_chains()
        .into_iter()
        .map(|(operator, read)| {
            let retained = read.into_iter().map(ReadChain::into_retained).collect();
            (operator, retained)
        })
        .collect();
    let admission = next_admission(&held)?;
    let held_branches = held_node_list_branches(&held)?;
    for branch in &held_branches {
        if let Entry::Vacant(slot) = chains.entry(branch.operator) {
            slot.insert(held_log(storage, logs, &branch.operator).await?.retained());
        }
    }
    let arriving: Vec<BranchRecord> =
        node_list_branches(publish.blob_id, admission, &record).collect();
    let kept = select_branches(&held_branches, &arriving, &chains);
    let already_held = held.iter().any(|stored| stored.blob_id == publish.blob_id);
    if !already_held && !kept.contains_key(&publish.blob_id) {
        return Err(rejected(dropped_cause(&held_branches, &arriving, &chains)));
    }
    Ok(Selection { held, kept })
}

/// Why the selection keeps none of the arriving record's branches: no
/// retained chain lists any of its signing host keys `Current` in a host
/// role, or a branch it opens finds no room under the per-operator branch
/// bound, or a record the node holds stands in its place on every branch.
fn dropped_cause(
    held: &[BranchRecord],
    arriving: &[BranchRecord],
    chains: &BTreeMap<Identifier, Vec<RetainedChain>>,
) -> &'static str {
    let listed: Vec<&BranchRecord> = arriving
        .iter()
        .filter(|branch| !listing_chains(chains, &branch.operator, &branch.host_key_id).is_empty())
        .collect();
    if listed.is_empty() {
        return "no chain this node retains lists the record's signing host key `Current` in a host role";
    }
    let opens_a_branch = listed.iter().any(|branch| {
        !held
            .iter()
            .any(|held| held.operator == branch.operator && held.host_key_id == branch.host_key_id)
    });
    if opens_a_branch {
        "the per-operator branch bound holds no room for the branch the record opens"
    } else {
        "the record's selection keeps a record this node already holds in its place"
    }
}
