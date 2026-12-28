//! Tests of the service-record read's settlement (`03-identity.md`
//! §3.10.13 "How a reader settles one read" and the contested paragraph):
//! each drives [`ServiceRecordRead::walks`] through a port the test serves
//! and settles what the walks read with [`ServiceRecordRead::settle`].
//!
//! Every record is built from raw field bytes and signed here, so a test can
//! serve records no writer's encoder would produce (past the entry cap, at
//! the maximum sequence, under the wrong key).

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use scp_crypto::signature_field::SCP_SIGNATURE_BYTES;
use scp_kel::{MaybeSend, ResolutionInput, ResolutionVerdict, SourceRead, classify};
use sha2::{Digest, Sha256};

use crate::crypto::forgeries::sign_active;

use super::*;
use crate::bytes::put_var;
use crate::node::accept::{NodeListSource, PageBlob, PageQuery};
use crate::node::frame::join_frame;
use crate::node::resolve::ResolutionQuery;
use crate::node::service::{SCP_NODE_TYPE, SERVICE_RECORD_FRAME_VERSION};
use crate::test_kel::{Identity, TestResult, incept, key, key_id};

/// The seeds of [`identity`]: its root member, its `#active` key (the
/// designated service-record key) and its committed next key.
const ROOT: u8 = 0x11;
const ACTIVE: u8 = 0x12;
const NEXT: u8 = 0x15;

/// A fixed read instant, and an earlier one a restored mark carries.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_hours(500_000)
}

fn earlier() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_hours(400_000)
}

fn url(name: &str) -> TestResult<NodeUrl> {
    Ok(NodeUrl::new(&format!("wss://{name}.example/scp/v1"))?)
}

fn urls(names: &[&str]) -> TestResult<Vec<NodeUrl>> {
    names.iter().map(|name| url(name)).collect()
}

fn identity() -> TestResult<Identity> {
    incept(ROOT, ACTIVE, NEXT)
}

/// `SHA-256("scp:svc:" ‖ identifier)`, computed here (§3.10.13).
fn svc_routing(identifier: &Identifier) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"scp:svc:")
        .chain_update(identifier.as_bytes())
        .finalize()
        .into()
}

/// A frame naming `identifier` at `sequence` with `count` `SCPNode` entries
/// whose hosts start with `tag`, signed by `signer`'s key over the
/// §3.10.13 preimage.
fn frame_of(
    identifier: &Identifier,
    signer: u8,
    sequence: u64,
    count: u32,
    tag: &str,
) -> TestResult<Vec<u8>> {
    let mut fields = identifier.as_bytes().to_vec();
    fields.extend_from_slice(&sequence.to_be_bytes());
    fields.extend_from_slice(&count.to_be_bytes());
    for index in 0..count {
        for text in [
            format!("#node-{index}"),
            SCP_NODE_TYPE.to_owned(),
            format!("wss://{tag}{index}.example/scp/v1"),
        ] {
            put_var(&mut fields, text.as_bytes()).ok_or("an entry string fits")?;
        }
    }
    let signature = sign_active(&key(signer)?, &service_preimage(&fields))?;
    let mut value = fields;
    value.extend_from_slice(signature.as_bytes());
    Ok(join_frame(
        SERVICE_RECORD_FRAME_VERSION,
        identifier.as_bytes(),
        &value,
    ))
}

/// The §3.10.13 preimage of `fields`: `"SCP-SERVICE-RECORD-V1:" ‖ fields`,
/// which the signer signs whole (§9.5).
fn service_preimage(fields: &[u8]) -> Vec<u8> {
    [b"SCP-SERVICE-RECORD-V1:".as_slice(), fields].concat()
}

/// [`identity`]'s record at `sequence`, one entry, signed by `#active`.
fn record(sequence: u64, tag: &str) -> TestResult<Vec<u8>> {
    frame_of(&identity()?.identifier, ACTIVE, sequence, 1, tag)
}

/// How one node answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    Honest,
    Unreachable,
    /// Serves the first page and fails every later query.
    FailsAfterFirstPage,
}

/// The nodes a test serves, each blob on its own page, so a walk of a node
/// holding a blob issues a second query. It records every query.
#[derive(Default)]
struct Net {
    behaviour: BTreeMap<String, Behaviour>,
    blobs: BTreeMap<(String, [u8; 32]), Vec<PageBlob>>,
    queries: Mutex<Vec<(String, PageQuery)>>,
}

impl Net {
    /// Stores `frames` at `node`, at `identifier`'s `scp:svc:` address.
    fn serve(&mut self, node: &NodeUrl, identifier: &Identifier, frames: &[Vec<u8>]) {
        self.behaviour
            .entry(node.as_str().to_owned())
            .or_insert(Behaviour::Honest);
        let held = self
            .blobs
            .entry((node.as_str().to_owned(), svc_routing(identifier)))
            .or_default();
        for frame in frames {
            let stored_at = u64::try_from(held.len()).unwrap_or(u64::MAX);
            held.push(PageBlob {
                blob_id: Sha256::digest(frame).into(),
                stored_at,
                blob: frame.clone(),
            });
        }
    }

    fn serve_all(&mut self, nodes: &[NodeUrl], frames: &[Vec<u8>]) -> TestResult {
        let identifier = identity()?.identifier;
        for node in nodes {
            self.serve(node, &identifier, frames);
        }
        Ok(())
    }

    fn set(&mut self, node: &NodeUrl, behaviour: Behaviour) {
        self.behaviour.insert(node.as_str().to_owned(), behaviour);
    }

    fn queries(&self) -> TestResult<Vec<(String, PageQuery)>> {
        Ok(self.queries.lock().map_err(|_| "poisoned")?.clone())
    }

    fn page(&self, url: &NodeUrl, query: PageQuery) -> Result<Vec<PageBlob>, &'static str> {
        self.queries
            .lock()
            .map_err(|_| "poisoned")?
            .push((url.as_str().to_owned(), query));
        match self.behaviour.get(url.as_str()) {
            Some(Behaviour::Unreachable) => return Err("the node is unreachable"),
            Some(Behaviour::FailsAfterFirstPage) if query.after.is_some() => {
                return Err("the node stopped answering");
            }
            Some(Behaviour::Honest | Behaviour::FailsAfterFirstPage) | None => {}
        }
        Ok(self
            .blobs
            .get(&(url.as_str().to_owned(), query.routing_id))
            .and_then(|held| {
                held.iter()
                    .find(|blob| {
                        query
                            .after
                            .is_none_or(|after| (blob.stored_at, blob.blob_id) > after)
                    })
                    .cloned()
            })
            .into_iter()
            .collect())
    }
}

impl NodeListSource for Net {
    type Error = &'static str;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, Self::Error>> + MaybeSend {
        std::future::ready(self.page(url, query))
    }
}

/// Polls `future` to completion: every port here answers at once.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

/// A read of [`identity`] over `sources`, every one of `listed` listed, no
/// node the verifier runs.
fn read_over(sources: &[NodeUrl], listed: &[NodeUrl]) -> TestResult<ServiceRecordRead> {
    Ok(ServiceRecordRead {
        identifier: identity()?.identifier,
        listed: listed.iter().cloned().collect(),
        sources: sources.to_vec(),
        verifier_runs: HashSet::new(),
    })
}

/// Drives every walk of `read` over `net` and settles them under `basis`.
fn settle(
    read: &ServiceRecordRead,
    net: &Net,
    basis: KeyStateBasis<'_>,
    held: Option<&ServiceRecordMark>,
) -> (ServiceRecordVerdict, Option<ServiceRecordMark>) {
    let mut walks = read.walks::<&'static str>();
    for walk in walks.sources_mut() {
        while let Some(query) = walk.next_query() {
            let url = walk.url().clone();
            walk.feed(block_on(net.query_page(&url, query)));
        }
    }
    read.settle(walks, basis, held, now())
}

/// Settles `read` under [`identity`]'s resolved state.
fn settle_resolved(
    read: &ServiceRecordRead,
    net: &Net,
    held: Option<&ServiceRecordMark>,
) -> TestResult<(ServiceRecordVerdict, Option<ServiceRecordMark>)> {
    let resolved = identity()?.resolved()?;
    Ok(settle(read, net, KeyStateBasis::Resolved(&resolved), held))
}

/// A mark holding `frame`, anchored at `log`'s head, accepted [`earlier`].
fn mark_at(frame: &[u8], log: &Identity, key_seed: u8) -> TestResult<ServiceRecordMark> {
    let sequence = u64::try_from(log.units().len())? - 1;
    Ok(ServiceRecordMark::restore(
        frame,
        key_id(key_seed)?,
        earlier(),
        log.head,
        sequence,
    )?)
}

/// The sequence an `Adopted` verdict's record carries.
fn adopted_sequence(verdict: &ServiceRecordVerdict) -> TestResult<u64> {
    match verdict {
        ServiceRecordVerdict::Adopted { record } => Ok(record.sequence()),
        other => Err(format!("expected Adopted, got {other:?}").into()),
    }
}

fn rejected_by(cause: ServiceRecordRejection) -> ServiceRecordVerdict {
    ServiceRecordVerdict::Rejected { cause }
}

// --- Decoding, identifier and signature --------------------------------------

/// §3.10.13: a blob that does not decode as a service-record frame is
/// dropped and decides nothing. Three listed nodes read to exhaustion serve
/// only a truncated frame, a frame with a trailing byte and a lone version
/// byte, so the reader returns `Absent`; served beside a valid record, they
/// leave it `Adopted`.
///
/// Mutant: a decode failure other than the two cap refusals is a refusal, so
/// the first read is `Rejected`.
#[test]
fn service_read_drops_truncated_and_trailing_frames() -> TestResult {
    let nodes = urls(&["a", "b", "c"])?;
    let valid = record(3, "n")?;
    let truncated = valid[..valid.len() - 1].to_vec();
    let mut trailing = valid.clone();
    trailing.push(0);
    let junk = vec![truncated, trailing, vec![SERVICE_RECORD_FRAME_VERSION]];
    let mut net = Net::default();
    net.serve_all(&nodes, &junk)?;
    let read = read_over(&nodes, &nodes)?;
    assert_eq!(
        settle_resolved(&read, &net, None)?,
        (ServiceRecordVerdict::Absent, None)
    );
    net.serve_all(&nodes, &[valid])?;
    let (verdict, mark) = settle_resolved(&read, &net, None)?;
    assert_eq!(adopted_sequence(&verdict)?, 3);
    assert_eq!(mark.map(|mark| mark.sequence()), Some(3));
    Ok(())
}

/// Criterion 20 (§3.10.10, §3.10.13): a node serves another identity's
/// signature-valid record at the read identity's `scp:svc:` address, and
/// the read returns `Rejected{IdentifierMismatch}`.
///
/// Mutant: `check` skips the identifier comparison, so the record fails the
/// read identity's designated key and the cause is `SignatureInvalid`.
#[test]
fn read_service_record_rejects_other_identity() -> TestResult {
    let other = incept(0x31, 0x32, 0x35)?;
    let foreign = frame_of(&other.identifier, 0x32, 1, 1, "x")?;
    let nodes = urls(&["a", "b", "c"])?;
    let mut net = Net::default();
    for node in &nodes {
        net.serve(
            node,
            &identity()?.identifier,
            std::slice::from_ref(&foreign),
        );
    }
    let read = read_over(&nodes, &nodes)?;
    assert_eq!(
        settle_resolved(&read, &net, None)?.0,
        rejected_by(ServiceRecordRejection::IdentifierMismatch)
    );
    Ok(())
}

/// §3.10.13: the identifier check runs before any signature check, so a
/// record naming another identifier under a key nobody designates is
/// `IdentifierMismatch`, and the read identity's record under a key its
/// state does not designate (its root member) is `SignatureInvalid`.
#[test]
fn identifier_check_precedes_signature_check() -> TestResult {
    let nodes = urls(&["a", "b", "c"])?;
    let read = read_over(&nodes, &nodes)?;
    let mut net = Net::default();
    let other = Identifier::from_bytes([0x5a; 32]);
    for node in &nodes {
        net.serve(
            node,
            &identity()?.identifier,
            &[frame_of(&other, 0x77, 1, 1, "x")?],
        );
    }
    assert_eq!(
        settle_resolved(&read, &net, None)?.0,
        rejected_by(ServiceRecordRejection::IdentifierMismatch)
    );
    let mut net = Net::default();
    net.serve_all(
        &nodes,
        &[frame_of(&identity()?.identifier, ROOT, 1, 1, "x")?],
    )?;
    assert_eq!(
        settle_resolved(&read, &net, None)?.0,
        rejected_by(ServiceRecordRejection::SignatureInvalid)
    );
    Ok(())
}

// --- Numeric bounds ----------------------------------------------------------

/// `MAX_SERVICE_RECORD_ENTRIES` is 64: records of 63 and 64 entries are
/// adopted and one of 65 is `Rejected{TooManyEntries}`.
#[test]
fn entry_cap_at_63_64_and_65() -> TestResult {
    let nodes = urls(&["a", "b", "c"])?;
    let read = read_over(&nodes, &nodes)?;
    let identifier = identity()?.identifier;
    for (count, adopted) in [(63, true), (64, true), (65, false)] {
        let mut net = Net::default();
        net.serve_all(&nodes, &[frame_of(&identifier, ACTIVE, 1, count, "e")?])?;
        let (verdict, _) = settle_resolved(&read, &net, None)?;
        if adopted {
            assert_eq!(adopted_sequence(&verdict)?, 1, "{count} entries");
        } else {
            assert_eq!(verdict, rejected_by(ServiceRecordRejection::TooManyEntries));
        }
    }
    Ok(())
}

/// A record at `u64::MAX − 1` is adopted and one at `u64::MAX` is
/// `Rejected{SequenceExhausted}`.
#[test]
fn sequence_at_max_minus_one_and_max() -> TestResult {
    let nodes = urls(&["a", "b", "c"])?;
    let read = read_over(&nodes, &nodes)?;
    let mut net = Net::default();
    net.serve_all(&nodes, &[record(u64::MAX - 1, "s")?])?;
    assert_eq!(
        adopted_sequence(&settle_resolved(&read, &net, None)?.0)?,
        u64::MAX - 1
    );
    let mut net = Net::default();
    net.serve_all(&nodes, &[record(u64::MAX, "s")?])?;
    assert_eq!(
        settle_resolved(&read, &net, None)?.0,
        rejected_by(ServiceRecordRejection::SequenceExhausted)
    );
    Ok(())
}

/// A reader holding no mark needs `FIRST_CONTACT_FLOOR` (3) listed URLs
/// read to exhaustion that served a candidate: two give
/// `Inconclusive{2, 2}`, three and four give `Adopted`.
#[test]
fn first_contact_floor_at_two_three_and_four() -> TestResult {
    let all = urls(&["a", "b", "c", "d"])?;
    for (count, expected) in [(2usize, false), (3, true), (4, true)] {
        let nodes = &all[..count];
        let mut net = Net::default();
        net.serve_all(nodes, &[record(1, "f")?])?;
        let (verdict, mark) = settle_resolved(&read_over(nodes, nodes)?, &net, None)?;
        if expected {
            assert_eq!(adopted_sequence(&verdict)?, 1, "{count} nodes");
            assert!(mark.is_some());
        } else {
            assert_eq!(
                (verdict, mark),
                (
                    ServiceRecordVerdict::Inconclusive {
                        exhausted: 2,
                        reached: 2
                    },
                    None
                )
            );
        }
    }
    Ok(())
}

// --- The mark ----------------------------------------------------------------

/// The mark at sequence 5, read from one node under no floor: a record at 4
/// is no candidate and the read is `Absent` with the mark kept; the held
/// record again is `Adopted` and moves only `accepted_at`, under a state
/// whose head differs from the anchor, so the anchor provably stays; another
/// record at 5 is `Equivocation`; a record at 6 is `Adopted` and becomes the
/// mark, anchored at the resolved head.
///
/// Mutants: the stale check refuses at or below the mark, so the held record
/// is not adopted; the renewal re-anchors at the resolved head; a held record
/// at the top sequence is not counted, so the other record at 5 is adopted.
#[test]
fn served_record_below_equal_and_above_the_mark() -> TestResult {
    let log = identity()?;
    let held_frame = record(5, "h")?;
    let held = mark_at(&held_frame, &log, ACTIVE)?;
    let node = urls(&["a"])?;
    let read = read_over(&node, &node)?;

    let mut net = Net::default();
    net.serve_all(&node, &[record(4, "h")?])?;
    assert_eq!(
        settle_resolved(&read, &net, Some(&held))?,
        (ServiceRecordVerdict::Absent, Some(held.clone()))
    );

    let extended = log.install_hosts(&[(0x41, 0x42)])?;
    let resolved = extended.resolved()?;
    assert_ne!(
        (resolved.head_digest(), resolved.head_sequence()),
        (*held.anchor_head(), held.anchor_sequence())
    );
    let mut net = Net::default();
    net.serve_all(&node, std::slice::from_ref(&held_frame))?;
    let (verdict, mark) = settle(&read, &net, KeyStateBasis::Resolved(&resolved), Some(&held));
    assert_eq!(adopted_sequence(&verdict)?, 5);
    let mark = mark.ok_or("the held record keeps its mark")?;
    assert_eq!(mark.accepted_at(), now());
    assert_eq!(
        (mark.frame(), mark.anchor_head(), mark.anchor_sequence()),
        (held.frame(), held.anchor_head(), held.anchor_sequence())
    );

    let mut net = Net::default();
    net.serve_all(&node, &[record(5, "other")?])?;
    assert_eq!(
        settle_resolved(&read, &net, Some(&held))?,
        (
            rejected_by(ServiceRecordRejection::Equivocation),
            Some(held.clone())
        )
    );

    let mut net = Net::default();
    net.serve_all(&node, &[record(6, "h")?])?;
    let (verdict, mark) = settle(&read, &net, KeyStateBasis::Resolved(&resolved), Some(&held));
    assert_eq!(adopted_sequence(&verdict)?, 6);
    let mark = mark.ok_or("an adopted record is the mark")?;
    assert_eq!(
        (
            mark.sequence(),
            mark.accepted_at(),
            mark.designated_key_id()
        ),
        (6, now(), &key_id(ACTIVE)?)
    );
    assert_eq!(
        (*mark.anchor_head(), mark.anchor_sequence()),
        (resolved.head_digest(), resolved.head_sequence())
    );
    Ok(())
}

/// `frame`'s signed fields under a second valid signature by `#active`:
/// composite signing is hedged (§9.5), so the signature bytes differ.
fn resigned(frame: &[u8]) -> TestResult<Vec<u8>> {
    let fields = frame
        .get(33..frame.len() - SCP_SIGNATURE_BYTES)
        .ok_or("a frame carries fields and a signature")?;
    let signature = sign_active(&key(ACTIVE)?, &service_preimage(fields))?;
    let mut value = fields.to_vec();
    value.extend_from_slice(signature.as_bytes());
    Ok(join_frame(
        SERVICE_RECORD_FRAME_VERSION,
        identity()?.identifier.as_bytes(),
        &value,
    ))
}

/// A renewal returns the held record, not a served copy: the held record's
/// signed bytes under another signature are the held record, and the
/// verdict's frame is the held frame.
///
/// Mutant: the renewal returns the first served copy.
#[test]
fn renewal_returns_the_held_record() -> TestResult {
    let held_frame = record(5, "h")?;
    let held = mark_at(&held_frame, &identity()?, ACTIVE)?;
    let copy = resigned(&held_frame)?;
    assert_ne!(copy, held_frame);
    let node = urls(&["a"])?;
    let read = read_over(&node, &node)?;
    let mut net = Net::default();
    net.serve_all(&node, &[copy])?;
    match settle_resolved(&read, &net, Some(&held))?.0 {
        ServiceRecordVerdict::Adopted { record } => assert_eq!(record.frame(), &held_frame[..]),
        other => return Err(format!("expected Adopted, got {other:?}").into()),
    }
    Ok(())
}

/// Two candidates at the top sequence with different signed bytes are
/// `Rejected{Equivocation}`; a different record below the top sequence is
/// no equivocation, and byte-identical copies are one record.
#[test]
fn equivocation_at_the_top_sequence_only() -> TestResult {
    let nodes = urls(&["a", "b", "c"])?;
    let read = read_over(&nodes, &nodes)?;
    let mut net = Net::default();
    net.serve_all(&nodes[..2], &[record(7, "x")?])?;
    net.serve_all(&nodes[2..], &[record(7, "y")?])?;
    assert_eq!(
        settle_resolved(&read, &net, None)?,
        (rejected_by(ServiceRecordRejection::Equivocation), None)
    );
    let mut net = Net::default();
    net.serve_all(&nodes, &[record(8, "x")?])?;
    net.serve_all(&nodes[..1], &[record(7, "y")?])?;
    assert_eq!(adopted_sequence(&settle_resolved(&read, &net, None)?.0)?, 8);
    Ok(())
}

/// With no candidate, a reader holding no mark reports the refusal furthest
/// down the check order: `SignatureInvalid` over `IdentifierMismatch` over
/// `SequenceExhausted` over `TooManyEntries`.
///
/// Mutant: the read reports the first refusal it met, so each pair reports
/// its first record's cause.
#[test]
fn refusal_precedence_without_a_candidate() -> TestResult {
    let log = identity()?;
    let nodes = urls(&["a", "b", "c"])?;
    let read = read_over(&nodes, &nodes)?;
    let bad_signature = frame_of(&log.identifier, ROOT, 6, 1, "p")?;
    let mismatch = frame_of(&Identifier::from_bytes([0x5a; 32]), ACTIVE, 6, 1, "p")?;
    let exhausted = record(u64::MAX, "p")?;
    let too_many = frame_of(&log.identifier, ACTIVE, 6, 65, "p")?;
    let cases = [
        (
            vec![mismatch.clone(), bad_signature],
            ServiceRecordRejection::SignatureInvalid,
        ),
        (
            vec![exhausted.clone(), mismatch],
            ServiceRecordRejection::IdentifierMismatch,
        ),
        (
            vec![too_many.clone(), exhausted],
            ServiceRecordRejection::SequenceExhausted,
        ),
        (vec![too_many], ServiceRecordRejection::TooManyEntries),
    ];
    for (frames, cause) in cases {
        let mut net = Net::default();
        net.serve_all(&nodes, &frames)?;
        assert_eq!(
            settle_resolved(&read, &net, None)?,
            (rejected_by(cause), None)
        );
    }
    Ok(())
}

/// A reader holding a mark with no candidate returns `Absent` and keeps its
/// mark whatever one node refused: an over-cap frame, a frame at the maximum
/// sequence, another identity's record, a record under the wrong key, and a
/// genuine record below the mark, each served alone.
///
/// Mutant: a refusal outranks `Absent` for a mark holder, so each read is
/// `Rejected`.
#[test]
fn mark_holder_is_absent_whatever_was_refused() -> TestResult {
    let log = identity()?;
    let held = mark_at(&record(5, "h")?, &log, ACTIVE)?;
    let node = urls(&["a"])?;
    let read = read_over(&node, &node)?;
    let refused = [
        frame_of(&log.identifier, ACTIVE, 6, 65, "p")?,
        record(u64::MAX, "p")?,
        frame_of(&Identifier::from_bytes([0x5a; 32]), ACTIVE, 6, 1, "p")?,
        frame_of(&log.identifier, ROOT, 6, 1, "p")?,
        record(4, "p")?,
    ];
    for frame in refused {
        let mut net = Net::default();
        net.serve_all(&node, &[frame])?;
        assert_eq!(
            settle_resolved(&read, &net, Some(&held))?,
            (ServiceRecordVerdict::Absent, Some(held.clone()))
        );
    }
    Ok(())
}

/// A refused record is no candidate, whatever another node served: a fourth
/// listed node serving a higher record under the wrong key leaves the three
/// nodes' record `Adopted`.
#[test]
fn refused_record_never_defeats_a_candidate() -> TestResult {
    let nodes = urls(&["a", "b", "c", "d"])?;
    let read = read_over(&nodes, &nodes)?;
    let mut net = Net::default();
    net.serve_all(&nodes[..3], &[record(2, "g")?])?;
    net.serve_all(
        &nodes[3..],
        &[frame_of(&identity()?.identifier, ROOT, 9, 1, "g")?],
    )?;
    assert_eq!(adopted_sequence(&settle_resolved(&read, &net, None)?.0)?, 2);
    Ok(())
}

/// §3.10.13 "The mark resets": after a rotation designates another key, the
/// held mark at 9 is reset before the checks and the read settles as a
/// first contact: one exhausted listed node's record at 1 under the new key
/// is `Inconclusive{1, 1}` with no mark; three nodes' record at 1 is
/// `Adopted` under no stale check; a record by the old key over three nodes
/// is `SignatureInvalid`, and the reset leaves no mark.
///
/// Mutants: the reset read skips the floor, so the one-node read adopts;
/// the mark is kept across the key change, so the record at 1 is stale.
#[test]
fn mark_resets_when_the_designated_key_changes() -> TestResult {
    let log = identity()?;
    let held = mark_at(&record(9, "r")?, &log, ACTIVE)?;
    let rotated = log.clone().rotate(0x13)?;
    let resolved = rotated.resolved()?;
    let basis = KeyStateBasis::Resolved(&resolved);
    let new_key_record = frame_of(&log.identifier, 0x13, 1, 1, "r")?;

    let one = urls(&["a"])?;
    let mut net = Net::default();
    net.serve_all(&one, std::slice::from_ref(&new_key_record))?;
    assert_eq!(
        settle(&read_over(&one, &one)?, &net, basis, Some(&held)),
        (
            ServiceRecordVerdict::Inconclusive {
                exhausted: 1,
                reached: 1
            },
            None
        )
    );

    let three = urls(&["a", "b", "c"])?;
    let read = read_over(&three, &three)?;
    let mut net = Net::default();
    net.serve_all(&three, &[new_key_record])?;
    let (verdict, mark) = settle(&read, &net, basis, Some(&held));
    assert_eq!(adopted_sequence(&verdict)?, 1);
    let mark = mark.ok_or("the new key's record is the mark")?;
    assert_eq!(
        (mark.sequence(), mark.designated_key_id()),
        (1, &key_id(0x13)?)
    );

    let mut net = Net::default();
    net.serve_all(&three, &[record(10, "r")?])?;
    assert_eq!(
        settle(&read, &net, basis, Some(&held)),
        (rejected_by(ServiceRecordRejection::SignatureInvalid), None)
    );
    Ok(())
}

/// A key state whose head sits below the mark's anchor keeps the mark and
/// settles nothing, though it designates another key than the one the held
/// record verifies under.
///
/// Mutant: the read resets the mark under the older state and adopts the old
/// key's record.
#[test]
fn state_behind_the_mark_keeps_the_mark() -> TestResult {
    let log = identity()?;
    let rotated = log.clone().rotate(0x13)?;
    let held = mark_at(&frame_of(&log.identifier, 0x13, 4, 1, "b")?, &rotated, 0x13)?;
    let nodes = urls(&["a", "b", "c"])?;
    let mut net = Net::default();
    net.serve_all(&nodes, &[record(7, "b")?])?;
    assert_eq!(
        settle_resolved(&read_over(&nodes, &nodes)?, &net, Some(&held))?,
        (
            rejected_by(ServiceRecordRejection::StateBehindMark),
            Some(held)
        )
    );
    Ok(())
}

/// The identifier refusals no served record decides: a key state of another
/// identity with nothing served, and walks opened for another identifier,
/// each with no mark; and a mark of another identity with candidates served,
/// which stays.
///
/// Mutants: each comparison is deleted, so the first two reads are `Absent`
/// and the third adopts.
#[test]
fn identifier_refusals_without_a_served_record() -> TestResult {
    let nodes = urls(&["a", "b", "c"])?;
    let read = read_over(&nodes, &nodes)?;
    let other = incept(0x31, 0x32, 0x35)?;
    let other_state = other.resolved()?;
    assert_eq!(
        settle(
            &read,
            &Net::default(),
            KeyStateBasis::Resolved(&other_state),
            None
        ),
        (
            rejected_by(ServiceRecordRejection::IdentifierMismatch),
            None
        )
    );

    let other_read = ServiceRecordRead {
        identifier: other.identifier,
        ..read.clone()
    };
    let resolved = identity()?.resolved()?;
    assert_eq!(
        read.settle(
            other_read.walks::<()>(),
            KeyStateBasis::Resolved(&resolved),
            None,
            now()
        ),
        (
            rejected_by(ServiceRecordRejection::IdentifierMismatch),
            None
        )
    );

    let foreign = mark_at(&frame_of(&other.identifier, 0x32, 2, 1, "m")?, &other, 0x32)?;
    let mut net = Net::default();
    net.serve_all(&nodes, &[record(3, "m")?])?;
    assert_eq!(
        settle_resolved(&read, &net, Some(&foreign))?,
        (
            rejected_by(ServiceRecordRejection::IdentifierMismatch),
            Some(foreign)
        )
    );
    Ok(())
}

// --- Absent, Inconclusive and the floor's count ------------------------------

/// With nothing served: a reader holding a mark returns `Absent` and keeps
/// it; a reader holding none returns `Absent` over three listed URLs read
/// to exhaustion and `Inconclusive{0, 2}` over two, or over three of which
/// one is unreachable.
#[test]
fn absent_with_and_without_a_mark() -> TestResult {
    let held = mark_at(&record(2, "z")?, &identity()?, ACTIVE)?;
    let nodes = urls(&["a", "b", "c"])?;
    let net = Net::default();
    assert_eq!(
        settle_resolved(&read_over(&nodes[..1], &nodes)?, &net, Some(&held))?,
        (ServiceRecordVerdict::Absent, Some(held.clone()))
    );
    assert_eq!(
        settle_resolved(&read_over(&nodes, &nodes)?, &net, None)?,
        (ServiceRecordVerdict::Absent, None)
    );
    let below = (
        ServiceRecordVerdict::Inconclusive {
            exhausted: 0,
            reached: 2,
        },
        None,
    );
    assert_eq!(
        settle_resolved(&read_over(&nodes[..2], &nodes)?, &net, None)?,
        below
    );
    let mut net = Net::default();
    net.set(&nodes[2], Behaviour::Unreachable);
    assert_eq!(
        settle_resolved(&read_over(&nodes, &nodes)?, &net, None)?,
        below
    );
    Ok(())
}

/// The floor counts distinct listed URLs read to exhaustion that served a
/// candidate: a listed node that fails after its first page, an unlisted
/// node, a listed node the verifier runs, and a second spelling of a listed
/// URL count toward no floor, though each serves the record; `reached`
/// counts the three listed nodes that answered. A reader holding a mark is
/// under no floor and adopts the same read.
///
/// Mutants: the floor counts every source that served a candidate, so the
/// read is `Adopted`; `walks` opens one walk per spelling.
#[test]
fn floor_counts_listed_exhausted_sources_only() -> TestResult {
    let nodes = urls(&["a", "b", "c", "d", "e"])?;
    let (listed_a, run) = (&nodes[0], &nodes[4]);
    let failing = &nodes[2];
    let a_again = NodeUrl::new("wss://A.EXAMPLE:443/scp/v1")?;
    let mut net = Net::default();
    net.serve_all(&nodes, &[record(2, "w")?])?;
    net.set(failing, Behaviour::FailsAfterFirstPage);
    let mut sources = nodes.clone();
    sources.push(a_again);
    let read = ServiceRecordRead {
        identifier: identity()?.identifier,
        listed: [&nodes[0], &nodes[1], &nodes[2], &nodes[4]]
            .into_iter()
            .cloned()
            .collect(),
        sources,
        verifier_runs: HashSet::from([run.clone()]),
    };
    assert_eq!(read.walks::<&'static str>().walks.len(), 5);
    assert_eq!(
        settle_resolved(&read, &net, None)?,
        (
            ServiceRecordVerdict::Inconclusive {
                exhausted: 2,
                reached: 3
            },
            None
        )
    );
    let held = mark_at(&record(1, "w")?, &identity()?, ACTIVE)?;
    assert_eq!(
        adopted_sequence(&settle_resolved(&read, &net, Some(&held))?.0)?,
        2
    );
    let first_pages = net
        .queries()?
        .into_iter()
        .filter(|(node, page)| node == listed_a.as_str() && page.after.is_none())
        .count();
    assert_eq!(first_pages, 2, "one walk of `a` per read");
    Ok(())
}

/// Every walk queries `SHA-256("scp:svc:" ‖ identifier)`, never the
/// key-event address.
#[test]
fn walks_query_the_service_record_address() -> TestResult {
    let nodes = urls(&["a", "b", "c"])?;
    let mut net = Net::default();
    net.serve_all(&nodes, &[record(1, "q")?])?;
    let _ = settle_resolved(&read_over(&nodes, &nodes)?, &net, None)?;
    let routing = svc_routing(&identity()?.identifier);
    let queries = net.queries()?;
    assert_ne!(queries, [] as [(String, PageQuery); 0]);
    assert!(queries.iter().all(|(_, query)| query.routing_id == routing));
    Ok(())
}

/// A key-event resolution's walks and a service-record read's walks are two
/// types; this is the positive control for the `compile_fail` doctests on
/// [`ServiceRecordWalks`].
#[test]
fn walks_of_a_read_settle() -> TestResult {
    let nodes = urls(&["a"])?;
    let resolution = ResolutionQuery {
        identifier: identity()?.identifier,
        listed: HashSet::new(),
        fallback: nodes.clone(),
        own: Vec::new(),
        bootstrap: Vec::new(),
        verifier_runs: HashSet::new(),
    };
    let _ = resolution.walks::<()>();
    let read = read_over(&nodes, &nodes)?;
    let resolved = identity()?.resolved()?;
    let walks = read.walks::<()>();
    let (verdict, _) = read.settle(walks, KeyStateBasis::Resolved(&resolved), None, now());
    assert!(matches!(verdict, ServiceRecordVerdict::Inconclusive { .. }));
    Ok(())
}

// --- The contested arm -------------------------------------------------------

/// The verification basis of a first-contact `Contested` verdict over
/// `prefix` and two `KeyState`s past it, each root-signed at one position
/// (§9.7.4.2 R6's rank-3 tie).
fn contested_over(prefix: &Identity) -> TestResult<ContestedBasis> {
    let tip = |branch: Identity| -> TestResult<Vec<u8>> {
        branch
            .units()
            .last()
            .cloned()
            .ok_or_else(|| "a branch has a head".into())
    };
    let mut units = prefix.units().to_vec();
    units.push(tip(prefix.clone().rotate(0x62)?)?);
    units.push(tip(prefix.clone().rotate(0x63)?)?);
    let listed: HashSet<NodeUrl> = urls(&["a", "b", "c"])?.into_iter().collect();
    let reads: Vec<SourceRead> = listed
        .iter()
        .map(|url| SourceRead {
            url: url.clone(),
            units: units.clone(),
            exhaustion: SourceExhaustion::Exhausted,
        })
        .collect();
    let classification = classify(ResolutionInput {
        identifier: prefix.identifier,
        held: None,
        reads: &reads,
        listed: &listed,
        own_nodes: &HashSet::new(),
        now: now(),
    })?;
    if !matches!(classification.verdict, ResolutionVerdict::Contested { .. }) {
        return Err(format!("expected Contested, got {:?}", classification.verdict).into());
    }
    classification
        .retention
        .and_then(|set| set.contested_basis())
        .ok_or_else(|| "a Contested verdict leaves a verification basis".into())
}

/// A read on the contested arm over `prefix` with no node to query.
fn settle_contested(
    prefix: &ContestedBasis,
    held: Option<&ServiceRecordMark>,
) -> TestResult<(ServiceRecordVerdict, Option<ServiceRecordMark>)> {
    let read = read_over(&[], &[])?;
    Ok(settle(
        &read,
        &Net::default(),
        KeyStateBasis::Contested(prefix),
        held,
    ))
}

/// The held record, anchored at the shared prefix's head and signed by the
/// key the prefix designates, qualifies: the read returns it as `Adopted`
/// and the mark unchanged. With no mark the read is `IdentityContested`.
///
/// Mutant: the arm always rejects.
#[test]
fn contested_adopts_the_held_record_anchored_in_the_prefix() -> TestResult {
    let prefix = identity()?;
    let basis = contested_over(&prefix)?;
    let held = mark_at(&record(4, "c")?, &prefix, ACTIVE)?;
    let (verdict, mark) = settle_contested(&basis, Some(&held))?;
    assert_eq!(adopted_sequence(&verdict)?, 4);
    assert_eq!(mark, Some(held));
    assert_eq!(
        settle_contested(&basis, None)?,
        (rejected_by(ServiceRecordRejection::IdentityContested), None)
    );
    Ok(())
}

/// A record the reader accepted under a branch past the shared prefix does
/// not qualify (Q1).
///
/// Mutant: the arm skips the anchor test.
#[test]
fn contested_rejects_a_record_accepted_past_the_prefix() -> TestResult {
    let prefix = identity()?;
    let basis = contested_over(&prefix)?;
    // A branch past the prefix that keeps its designated key, so the anchor
    // alone decides.
    let branch = prefix.install_hosts(&[(0x41, 0x42)])?;
    let held = mark_at(&record(4, "c")?, &branch, ACTIVE)?;
    assert_eq!(
        settle_contested(&basis, Some(&held))?,
        (
            rejected_by(ServiceRecordRejection::IdentityContested),
            Some(held)
        )
    );
    Ok(())
}

/// A record anchored inside the prefix but signed by a key the prefix's
/// head no longer designates does not qualify (Q2): the stored key index
/// decides nothing.
///
/// Mutant: the arm reads the key from the mark's stored index.
#[test]
fn contested_rejects_a_key_the_prefix_does_not_designate() -> TestResult {
    let inception = identity()?;
    let prefix = inception.clone().rotate(0x13)?;
    let basis = contested_over(&prefix)?;
    let held = mark_at(&record(4, "c")?, &inception, ACTIVE)?;
    assert_eq!(
        settle_contested(&basis, Some(&held))?.0,
        rejected_by(ServiceRecordRejection::IdentityContested)
    );
    Ok(())
}

/// Both conditions are re-tested on every read: a record that qualifies
/// against one shared prefix does not against a lower one that no longer
/// holds its anchor.
///
/// Mutant: a qualification carried from the first read.
#[test]
fn contested_retests_the_anchor_on_every_read() -> TestResult {
    let lower = identity()?;
    let upper = lower.clone().install_hosts(&[(0x41, 0x42)])?;
    let held = mark_at(&record(4, "c")?, &upper, ACTIVE)?;
    assert_eq!(
        adopted_sequence(&settle_contested(&contested_over(&upper)?, Some(&held))?.0)?,
        4
    );
    assert_eq!(
        settle_contested(&contested_over(&lower)?, Some(&held))?.0,
        rejected_by(ServiceRecordRejection::IdentityContested)
    );
    Ok(())
}

/// A stored frame with one signature byte flipped does not qualify.
///
/// Mutant: the arm trusts the stored frame without verifying it.
#[test]
fn contested_rejects_a_flipped_stored_frame() -> TestResult {
    let prefix = identity()?;
    let mut frame = record(4, "c")?;
    let last = frame.len() - 1;
    frame[last] ^= 0x01;
    let held = mark_at(&frame, &prefix, ACTIVE)?;
    assert_eq!(
        settle_contested(&contested_over(&prefix)?, Some(&held))?.0,
        rejected_by(ServiceRecordRejection::IdentityContested)
    );
    Ok(())
}

/// On the contested arm the reader reads no served record and moves no mark:
/// three listed nodes serve a newer valid record under the prefix's
/// designation, and the read still returns the held record and the held
/// mark.
///
/// Mutant: the arm settles the served records as the resolved arm does.
#[test]
fn contested_reads_no_served_record_and_moves_no_mark() -> TestResult {
    let prefix = identity()?;
    let basis = contested_over(&prefix)?;
    let held = mark_at(&record(4, "c")?, &prefix, ACTIVE)?;
    let nodes = urls(&["a", "b", "c"])?;
    let mut net = Net::default();
    net.serve_all(&nodes, &[record(9, "c")?])?;
    let (verdict, mark) = settle(
        &read_over(&nodes, &nodes)?,
        &net,
        KeyStateBasis::Contested(&basis),
        Some(&held),
    );
    assert_eq!(adopted_sequence(&verdict)?, 4);
    assert_eq!(mark, Some(held));
    Ok(())
}

/// `verify_contested` runs `verify`'s check in its order: a record of
/// another identifier under an undesignated key is `IdentifierMismatch`.
///
/// Mutant: the signature check runs first, so the error is `Signature`.
#[test]
fn verify_contested_checks_the_identifier_before_the_signature() -> TestResult {
    let basis = contested_over(&identity()?)?;
    let other = frame_of(&Identifier::from_bytes([0x5a; 32]), 0x77, 1, 1, "v")?;
    assert!(matches!(
        decode_service_record_frame(&other)?.verify_contested(&basis),
        Err(ServiceRecordVerifyError::IdentifierMismatch)
    ));
    Ok(())
}

/// A `ContestedBasis` of another identity is `Rejected{IdentifierMismatch}`.
///
/// Mutant: the arm skips the basis's identifier comparison, so the read's
/// own mark fails the other prefix's key and the read is `IdentityContested`.
#[test]
fn contested_basis_of_another_identity_is_refused() -> TestResult {
    let basis = contested_over(&incept(0x31, 0x32, 0x35)?)?;
    let held = mark_at(&record(4, "c")?, &identity()?, ACTIVE)?;
    assert_eq!(
        settle_contested(&basis, Some(&held))?,
        (
            rejected_by(ServiceRecordRejection::IdentifierMismatch),
            Some(held)
        )
    );
    Ok(())
}
