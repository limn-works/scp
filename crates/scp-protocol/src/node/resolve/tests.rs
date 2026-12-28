//! Tests of the resolution core (`03-identity.md` §3.10.4, §3.10.10;
//! `09-security-model.md` §9.7.4.2 R2, R3, R7, R8, R11, R14): each drives
//! [`ResolutionQuery::walks`] through a port the test serves and settles
//! what the walks read with [`ResolutionQuery::settle`].
//!
//! Every expected digest is a spec 25 constant or a `sha2` digest the test
//! computes over bytes it assembled; every expected key is the `key_id` of
//! a key the test derived from the seed it signed with.

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyRole, NodeUrl,
};
use scp_kel::{
    Continuation, EventPreimage, InceptionFields, InconclusiveCause, IndexedSignature,
    KeyStateFields, KeyStateSnapshot, MaybeSend, SequenceRange, SignerGroup, SnapshotEntry,
    TieClass, encode_preimage,
};
use sha2::{Digest, Sha256};

use super::*;
use crate::node::accept::{NodeListSource, PageBlob, PageQuery};
use crate::node::key_events::encode_key_event_frame;
use crate::test_kel::{Identity, TestResult, commitment, incept, key, key_id, public_key};

/// The seeds of the base identity criteria 16 and 17 extend: its root
/// member, its `#active` key and its committed next key.
const BASE_ROOT: u8 = 0x51;
const BASE_ACTIVE: u8 = 0x52;
const BASE_NEXT: u8 = 0x53;
/// The seed of the `#active` key the legal `KeyState` installs on the base.
const LEGAL_ACTIVE: u8 = 0x54;
/// The seed of the second `Current` `#active` key C16 lists.
const SECOND_ACTIVE: u8 = 0x55;

/// The node's default QUERY `limit` (`10-infrastructure-and-self-hosting.md`
/// §10.4.1), which a walk's `PageQuery` leaves unset.
const NODE_PAGE: usize = 100;

/// A fixed resolution instant.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_hours(500_000)
}

fn url(name: &str) -> TestResult<NodeUrl> {
    Ok(NodeUrl::new(&format!("wss://{name}.example/scp/v1"))?)
}

/// How one node answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// Serves every page.
    Honest,
    /// Fails every query.
    Unreachable,
    /// Serves the first page and fails every later one.
    FailsAfterFirstPage,
}

/// The nodes a test serves: per node, its behaviour and its blobs by
/// routing id, each page at most [`NODE_PAGE`] blobs after the cursor. It
/// records every query.
#[derive(Default)]
struct Net {
    behaviour: BTreeMap<String, Behaviour>,
    blobs: BTreeMap<(String, [u8; 32]), Vec<PageBlob>>,
    queries: Mutex<Vec<(String, PageQuery)>>,
}

impl Net {
    /// Stores `frames` at `node`, under `identifier`'s key-event routing id,
    /// after whatever the node holds there, each at its own `stored_at`.
    fn serve(&mut self, node: &NodeUrl, identifier: &Identifier, frames: &[Vec<u8>]) {
        self.behaviour
            .entry(node.as_str().to_owned())
            .or_insert(Behaviour::Honest);
        let held = self
            .blobs
            .entry((node.as_str().to_owned(), did_routing(identifier)))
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

    fn set(&mut self, node: &NodeUrl, behaviour: Behaviour) {
        self.behaviour.insert(node.as_str().to_owned(), behaviour);
    }

    fn queries(&self) -> TestResult<Vec<(String, PageQuery)>> {
        Ok(self.queries.lock().map_err(|_| "poisoned")?.clone())
    }
}

impl NodeListSource for Net {
    type Error = &'static str;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, Self::Error>> + MaybeSend {
        let page = self.page(url, query);
        std::future::ready(page)
    }
}

impl Net {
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
            .map_or_default(|held| {
                held.iter()
                    .filter(|blob| {
                        query
                            .after
                            .is_none_or(|after| (blob.stored_at, blob.blob_id) > after)
                    })
                    .take(NODE_PAGE)
                    .cloned()
                    .collect()
            }))
    }
}

/// `SHA-256("scp:did:" ‖ identifier)`, computed here (§3.10.4 step 1).
fn did_routing(identifier: &Identifier) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"scp:did:")
        .chain_update(identifier.as_bytes())
        .finalize()
        .into()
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

/// Drives every walk of `walks` over `net` to its end.
fn drive(net: &Net, walks: &mut Walks<&'static str>) {
    for walk in walks.sources_mut() {
        while let Some(query) = walk.next_query() {
            let url = walk.url().clone();
            walk.feed(block_on(net.query_page(&url, query)));
        }
    }
}

/// Drives every walk `query` names over `net` and settles them.
fn resolve(
    query: &ResolutionQuery,
    net: &Net,
    held: Option<&RetentionSet>,
    recorded: Option<HeadProvenance>,
) -> Result<Settled, ResolveCoreError> {
    let mut walks = query.walks();
    drive(net, &mut walks);
    query.settle(walks, held, recorded, now())
}

/// A first contact of `identifier` over `fallback`, every URL of it listed,
/// with no own node, no bootstrap node and no node the verifier runs.
fn first_contact(identifier: Identifier, fallback: &[NodeUrl]) -> ResolutionQuery {
    ResolutionQuery {
        identifier,
        listed: fallback.iter().cloned().collect(),
        fallback: fallback.to_vec(),
        own: Vec::new(),
        bootstrap: Vec::new(),
        verifier_runs: HashSet::new(),
    }
}

/// One frame per unit of `units`, each at its own sequence, under
/// `identifier`'s frame field.
fn frames(identifier: &Identifier, units: &[Vec<u8>]) -> TestResult<Vec<Vec<u8>>> {
    units
        .iter()
        .enumerate()
        .map(|(sequence, unit)| {
            Ok(encode_key_event_frame(
                identifier,
                u64::try_from(sequence)?,
                &[unit.as_slice()],
            )?)
        })
        .collect()
}

/// Every unit of `log` served as frames at each of `nodes`.
fn serve_log(net: &mut Net, nodes: &[&NodeUrl], log: &Identity) -> TestResult {
    let framed = frames(&log.identifier, log.units())?;
    for node in nodes {
        net.serve(node, &log.identifier, &framed);
    }
    Ok(())
}

/// The preimage digest of a unit, `SHA-256(signed preimage)`, computed from
/// the unit's own bytes: `BE32(len) ‖ signed preimage ‖ signatures`.
fn unit_digest(unit: &[u8]) -> TestResult<[u8; 32]> {
    let len = usize::try_from(u32::from_be_bytes(
        unit.get(..4).ok_or("short unit")?.try_into()?,
    ))?;
    let signed = unit.get(4..4 + len).ok_or("short unit")?;
    Ok(Sha256::digest(signed).into())
}

fn below_floor(exhausted: u32, reached: u32) -> ResolutionVerdict {
    ResolutionVerdict::Inconclusive {
        cause: InconclusiveCause::BelowFloor { exhausted, reached },
    }
}

fn key_state(settled: &Settled) -> TestResult<&ResolvedState> {
    settled
        .outcome
        .key_state
        .as_ref()
        .ok_or_else(|| format!("no key state: {:?}", settled.outcome.verdict).into())
}

/// The condition the head's key state lists `key` in, as `role`.
fn listed_as(state: &ResolvedState, key_id: &[u8; 32], role: EntryRole) -> Option<KeyCondition> {
    state
        .key_state()
        .keys
        .iter()
        .find(|entry| entry.key_id == *key_id && entry.role == role)
        .map(|entry| entry.condition)
}

// --- R2 and R3 (criteria 2 and 3) -----------------------------------------

/// Criterion 2 (§9.7.4.2 R2): a node that serves another identity's log in
/// frames whose unsigned field names the resolved identifier serves no
/// chain of it, so it counts toward no floor and the two honest nodes stay
/// below the floor.
///
/// Mutant (run, then restored): both recompute checks skipped, the one in
/// `validate_entry` (`crates/scp-kel/src/validate/entry.rs`) and the one in
/// `bind_inception` (`crates/scp-kel/src/validate/check.rs`), so the
/// foreign inception is read as the resolved identifier's. Skipping either
/// alone leaves the test green, because the other check still refuses it.
#[test]
fn resolve_discards_response_of_another_identifier() -> TestResult {
    let resolved = incept(0x11, 0x12, 0x13)?;
    let foreign = incept(0x21, 0x22, 0x23)?;
    let (a, b, c) = (url("a")?, url("b")?, url("c")?);
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b], &resolved)?;
    net.serve(
        &c,
        &resolved.identifier,
        &frames(&resolved.identifier, foreign.units())?,
    );
    let query = first_contact(resolved.identifier, &[a.clone(), b.clone(), c.clone()]);
    let settled = resolve(&query, &net, None, None)?;
    assert_eq!(settled.outcome.verdict, below_floor(2, 3));
    assert_eq!(settled.outcome.key_state, None);
    assert_eq!(
        settled.outcome.sources.exhausted,
        vec![a.clone(), b.clone()]
    );
    assert_eq!(settled.outcome.sources.nodes_reached, vec![a, b, c]);
    Ok(())
}

/// Criterion 3 (§9.7.4.2 R3, R14): a damaged signature on the event at
/// sequence 1 discards that event and leaves its position unserved, so the
/// resolution adopts the inception and returns no `Invalid`.
///
/// Mutant (run, then restored): `Served::read` in
/// `crates/scp-kel/src/verdict.rs` reads a validation with any discard as
/// an invalid inception, so the verdict is `Invalid`.
#[test]
fn resolve_skips_defective_later_event() -> TestResult {
    let log = incept(0x31, 0x32, 0x33)?.rotate(0x34)?;
    let mut units = log.units().to_vec();
    let damaged = units.get_mut(1).ok_or("no event at sequence 1")?;
    let last = damaged.last_mut().ok_or("empty unit")?;
    *last ^= 0x01;
    let inception = unit_digest(units.first().ok_or("no inception")?)?;
    let nodes = [url("a")?, url("b")?, url("c")?];
    let mut net = Net::default();
    let framed = frames(&log.identifier, &units)?;
    for node in &nodes {
        net.serve(node, &log.identifier, &framed);
    }
    let settled = resolve(&first_contact(log.identifier, &nodes), &net, None, None)?;
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Adopted {
            head: inception,
            baseline_decreased: false
        }
    );
    let state = key_state(&settled)?;
    assert_eq!(state.head_sequence(), 0);
    assert_eq!(
        listed_as(state, &key_id(0x32)?, EntryRole::Active),
        Some(KeyCondition::Current)
    );
    Ok(())
}

/// Criterion 3 (§9.7.4.2 R2, R3, R14): an inception that recomputes to the
/// served identifier and lists two `Current` `#active` keys makes the
/// identifier `Invalid`, with no key state.
///
/// Mutant (run, then restored): `Served::read` in
/// `crates/scp-kel/src/verdict.rs` reads `InceptionInvalid` as a source
/// that served no chain, so the verdict is `Inconclusive{MissingEvents}`.
#[test]
fn resolve_invalid_only_for_defective_inception() -> TestResult {
    let root = key(0xf1)?;
    let installed = [root.public_key(), public_key(0xf2)?, public_key(0xf3)?];
    let preimage = EventPreimage::inception(InceptionFields {
        root_group: root_group(),
        key_state: snapshot(vec![
            entry(&installed[0], EntryRole::RootMember, KeyCondition::Current),
            entry(&installed[1], EntryRole::Active, KeyCondition::Current),
            entry(&installed[2], EntryRole::Active, KeyCondition::Current),
        ]),
        continuation: Continuation::FixesCommitment(FixedCommitment {
            commitments: vec![CommitmentEntry {
                commitment: commitment(0xf4)?,
                custody_type: CustodyType::Passkey,
                key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
            }],
            next_threshold: 1,
        }),
        installed_keys: installed.to_vec(),
    });
    let (unit, _) = signed_unit(&preimage, &root)?;
    let identifier = encode_preimage(&preimage)?
        .inception_identifier()
        .ok_or("an inception derives its identifier")?;
    let nodes = [url("a")?, url("b")?, url("c")?];
    let mut net = Net::default();
    let framed = frames(&identifier, &[unit])?;
    for node in &nodes {
        net.serve(node, &identifier, &framed);
    }
    let settled = resolve(&first_contact(identifier, &nodes), &net, None, None)?;
    assert_eq!(settled.outcome.verdict, ResolutionVerdict::Invalid);
    assert_eq!(settled.outcome.key_state, None);
    Ok(())
}

// --- R8 (criterion 4) ------------------------------------------------------

/// Criterion 4 (§9.7.4.2 R8): the head is a `CommitmentRollover`, which
/// carries no key state, so the key state is the `KeyState` before it: the
/// key it installed `Current` in `#active` and the inception's `#active`
/// key `Superseded`.
///
/// Mutant (run, then restored): `scp_kel::replay` composes the state at the
/// inception, so the inception's `#active` key reads `Current`.
#[test]
fn resolve_key_state_from_latest_state_event() -> TestResult {
    let log = incept(0x41, 0x42, 0x43)?.rotate(0x44)?.rollover(0x45)?;
    let nodes = [url("a")?, url("b")?, url("c")?];
    let mut net = Net::default();
    serve_log(&mut net, &[&nodes[0], &nodes[1], &nodes[2]], &log)?;
    let settled = resolve(&first_contact(log.identifier, &nodes), &net, None, None)?;
    let rollover = unit_digest(log.units().last().ok_or("no head")?)?;
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Adopted {
            head: rollover,
            baseline_decreased: false
        }
    );
    let state = key_state(&settled)?;
    assert_eq!(state.head_sequence(), 2);
    assert_eq!(
        listed_as(state, &key_id(0x44)?, EntryRole::Active),
        Some(KeyCondition::Current)
    );
    assert_eq!(
        listed_as(state, &key_id(0x42)?, EntryRole::Active),
        Some(KeyCondition::Superseded)
    );
    Ok(())
}

// --- R11's floor and the sources (criterion 8) ----------------------------

/// Criterion 8: three listed nodes read to exhaustion meet the floor, the
/// identity's unlisted own node is reached and counted in no floor, and the
/// adopted head records `FloorRead`.
///
/// Mutant (run, then restored): `settle` assigns `SingleNode` to every
/// `Adopted` verdict.
#[test]
fn floor_met_three_listed_exhausted() -> TestResult {
    let log = incept(0x51, 0x52, 0x53)?.rotate(0x54)?;
    let (a, b, c, own) = (url("a")?, url("b")?, url("c")?, url("own")?);
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b, &c, &own], &log)?;
    let query = ResolutionQuery {
        own: vec![own.clone()],
        ..first_contact(log.identifier, &[a.clone(), b.clone(), c.clone()])
    };
    let settled = resolve(&query, &net, None, None)?;
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Adopted {
            head: log.head,
            baseline_decreased: false
        }
    );
    assert_eq!(key_state(&settled)?.head_digest(), log.head);
    assert_eq!(
        settled.outcome.sources,
        ResolutionSources {
            nodes_reached: vec![a.clone(), b.clone(), c.clone(), own],
            exhausted: vec![a, b, c],
            unexhausted: Vec::new(),
            head_provenance: HeadProvenance::FloorRead,
        }
    );
    assert_eq!(settled.outcome.unadopted_heads, Vec::<[u8; 32]>::new());
    Ok(())
}

/// Criterion 8's boundary: two listed nodes read to exhaustion are below
/// the floor, and three and four meet it with `FloorRead`.
///
/// Mutant (run, then restored): `settle`'s `>= FIRST_CONTACT_FLOOR` read as
/// `>`, so three exhausted URLs record `SingleNode`.
#[test]
fn floor_boundary_two_three_four() -> TestResult {
    let log = incept(0x61, 0x62, 0x63)?;
    for count in [2_u32, 3, 4] {
        let nodes: Vec<NodeUrl> = (0..count)
            .map(|at| url(&format!("n{at}")))
            .collect::<TestResult<_>>()?;
        let mut net = Net::default();
        serve_log(&mut net, &nodes.iter().collect::<Vec<_>>(), &log)?;
        let settled = resolve(&first_contact(log.identifier, &nodes), &net, None, None)?;
        if count == 2 {
            assert_eq!(settled.outcome.verdict, below_floor(2, 2), "{count}");
            assert_eq!(settled.outcome.key_state, None, "{count}");
        } else {
            assert_eq!(
                settled.outcome.verdict,
                ResolutionVerdict::Adopted {
                    head: log.head,
                    baseline_decreased: false
                },
                "{count}"
            );
            assert_eq!(
                settled.outcome.sources.head_provenance,
                HeadProvenance::FloorRead,
                "{count}"
            );
        }
        assert_eq!(settled.outcome.sources.exhausted, nodes, "{count}");
    }
    Ok(())
}

/// Criterion 8: the identity's own node, which the accepted list does not
/// hold, serves the chain and is reached, and neither the floor nor
/// `exhausted` counts it.
///
/// Mutant (run, then restored): `ResolutionQuery::exhausted` drops its
/// `listed` check, so `exhausted` names the own node.
#[test]
fn floor_ignores_unlisted_own_node() -> TestResult {
    let log = incept(0x71, 0x72, 0x73)?;
    let (a, b, own) = (url("a")?, url("b")?, url("own")?);
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b, &own], &log)?;
    let query = ResolutionQuery {
        own: vec![own.clone()],
        ..first_contact(log.identifier, &[a.clone(), b.clone()])
    };
    let settled = resolve(&query, &net, None, None)?;
    assert_eq!(settled.outcome.verdict, below_floor(2, 2));
    assert_eq!(
        settled.outcome.sources.exhausted,
        vec![a.clone(), b.clone()]
    );
    assert_eq!(settled.outcome.sources.nodes_reached, vec![a, b, own]);
    Ok(())
}

/// Criterion 8: a listed node that answers its first page and fails the
/// next is reached and unexhausted, counts toward no floor, and counts in
/// `BelowFloor.reached` as a listed URL that answered (§3.10.4 step 5).
///
/// Mutants (each run, then restored): `ResolutionQuery::exhausted` drops
/// its exhaustion check, so `exhausted` names the truncating node; and
/// `settle` keeps the classifier's `reached`, which counts that node as
/// one that never answered.
#[test]
fn floor_ignores_truncated_source() -> TestResult {
    let log = incept(0x81, 0x82, 0x83)?.rotate(0x84)?;
    let (a, b, c) = (url("a")?, url("b")?, url("c")?);
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b, &c], &log)?;
    net.set(&c, Behaviour::FailsAfterFirstPage);
    let settled = resolve(
        &first_contact(log.identifier, &[a.clone(), b.clone(), c.clone()]),
        &net,
        None,
        None,
    )?;
    assert_eq!(settled.outcome.verdict, below_floor(2, 3));
    assert_eq!(
        settled.outcome.sources,
        ResolutionSources {
            nodes_reached: vec![a.clone(), b.clone(), c.clone()],
            exhausted: vec![a, b],
            unexhausted: vec![c],
            head_provenance: HeadProvenance::SingleNode,
        }
    );
    Ok(())
}

/// Criterion 8: a listed node whose walk stops at R9's fetch bound with
/// frames unread is reached and unexhausted and counts toward no floor:
/// beside three exhausted listed nodes the verdict adopts on the floor,
/// and beside two it is `BelowFloor{2, 3}`, the stopped node counted as one
/// that answered.
///
/// Mutant (run, then restored): `settle`'s `unexhausted` list takes only
/// walks that failed, so the stopped node lands in no list but
/// `nodes_reached`.
#[test]
fn floor_ignores_source_stopped_at_fetch_bound() -> TestResult {
    let log = incept(0x85, 0x86, 0x87)?.rotate(0x88)?;
    let (a, b, c, d) = (url("a")?, url("b")?, url("c")?, url("d")?);
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b, &c, &d], &log)?;
    let stopped = |nodes: &[NodeUrl]| -> Result<Settled, ResolveCoreError> {
        let query = first_contact(log.identifier, nodes);
        let mut walks = query.walks();
        for walk in &mut walks.walks {
            if *walk.url() == d {
                // A one-byte fetch bound: the first blob is past it.
                *walk = PageWalk::within(
                    d.clone(),
                    routing_id(RoutingKind::KeyEvents, &log.identifier),
                    1,
                    usize::MAX,
                );
            }
        }
        drive(&net, &mut walks);
        query.settle(walks, None, None, now())
    };
    let settled = stopped(&[a.clone(), b.clone(), c.clone(), d.clone()])?;
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Adopted {
            head: log.head,
            baseline_decreased: false
        }
    );
    assert_eq!(
        settled.outcome.sources,
        ResolutionSources {
            nodes_reached: vec![a.clone(), b.clone(), c.clone(), d.clone()],
            exhausted: vec![a.clone(), b.clone(), c],
            unexhausted: vec![d.clone()],
            head_provenance: HeadProvenance::FloorRead,
        }
    );
    let settled = stopped(&[a.clone(), b.clone(), d.clone()])?;
    assert_eq!(settled.outcome.verdict, below_floor(2, 3));
    assert_eq!(settled.outcome.sources.exhausted, vec![a, b]);
    assert_eq!(settled.outcome.sources.unexhausted, vec![d]);
    Ok(())
}

/// Criterion 8 (§9.7.4.2 R11): a first contact whose listed nodes all
/// answer empty, each read to exhaustion, is a degree below the floor,
/// `BelowFloor{0, 3}`, and never `MissingEvents`, because no source was
/// left unread.
///
/// Mutant (run, then restored): `classify_under` in
/// `crates/scp-kel/src/verdict.rs` returns `MissingEvents` wherever no
/// exhausted source served a chain and no baseline is held.
#[test]
fn first_contact_with_no_chain_anywhere_is_below_floor() -> TestResult {
    let log = incept(0x8a, 0x8b, 0x8c)?;
    let (a, b, c) = (url("a")?, url("b")?, url("c")?);
    let net = Net::default();
    let settled = resolve(
        &first_contact(log.identifier, &[a.clone(), b.clone(), c.clone()]),
        &net,
        None,
        None,
    )?;
    assert_eq!(settled.outcome.verdict, below_floor(0, 3));
    assert_eq!(settled.outcome.key_state, None);
    assert_eq!(
        settled.outcome.sources,
        ResolutionSources {
            nodes_reached: vec![a, b, c],
            exhausted: Vec::new(),
            unexhausted: Vec::new(),
            head_provenance: HeadProvenance::SingleNode,
        }
    );
    Ok(())
}

/// Criterion 8 (§3.10.2): a bootstrap URL that is also an entry of the
/// accepted list counts toward the floor as that entry, and a bootstrap URL
/// off the list counts toward none.
///
/// Mutant (run, then restored): `ResolutionQuery::exhausted` refuses every
/// `bootstrap` URL, so the listed bootstrap node is left out of
/// `exhausted`.
#[test]
fn listed_bootstrap_url_counts_as_its_entry() -> TestResult {
    let log = incept(0x8d, 0x8e, 0x8f)?;
    let (a, b, boot) = (url("a")?, url("b")?, url("boot")?);
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b, &boot], &log)?;
    let query = |listed: &[&NodeUrl]| ResolutionQuery {
        identifier: log.identifier,
        listed: listed.iter().map(|url| (*url).clone()).collect(),
        fallback: vec![a.clone(), b.clone()],
        own: Vec::new(),
        bootstrap: vec![boot.clone()],
        verifier_runs: HashSet::new(),
    };
    let settled = resolve(&query(&[&a, &b, &boot]), &net, None, None)?;
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Adopted {
            head: log.head,
            baseline_decreased: false
        }
    );
    assert_eq!(
        settled.outcome.sources.exhausted,
        vec![a.clone(), b.clone(), boot.clone()]
    );
    assert_eq!(
        settled.outcome.sources.head_provenance,
        HeadProvenance::FloorRead
    );
    let settled = resolve(&query(&[&a, &b]), &net, None, None)?;
    assert_eq!(settled.outcome.verdict, below_floor(2, 2));
    assert_eq!(
        settled.outcome.sources.exhausted,
        vec![a.clone(), b.clone()]
    );
    assert_eq!(settled.outcome.sources.nodes_reached, vec![a, b, boot]);
    Ok(())
}

/// Criterion 8: two spellings of one node's URL are one source, which the
/// query walks once and the outcome names once, so two nodes stay below
/// the floor.
///
/// Mutant (run, then restored): `ResolutionQuery::walks` opens one walk per
/// listed spelling, so the node is walked twice.
#[test]
fn floor_counts_two_spellings_once() -> TestResult {
    let log = incept(0x91, 0x92, 0x93)?;
    let a = url("a")?;
    let a_again = NodeUrl::new("wss://A.EXAMPLE:443/scp/v1")?;
    let b = url("b")?;
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b], &log)?;
    let query = ResolutionQuery {
        own: vec![a_again],
        ..first_contact(log.identifier, &[a.clone(), b.clone()])
    };
    assert_eq!(query.walks::<&'static str>().walks.len(), 2);
    let settled = resolve(&query, &net, None, None)?;
    assert_eq!(settled.outcome.verdict, below_floor(2, 2));
    assert_eq!(settled.outcome.sources.exhausted, vec![a.clone(), b]);
    let first_pages = net
        .queries()?
        .into_iter()
        .filter(|(node, page)| node == a.as_str() && page.after.is_none())
        .count();
    assert_eq!(first_pages, 1);
    Ok(())
}

/// Criterion 8 (§9.7.4.2 R11): a listed node this verifier runs serves the
/// chain and counts toward no floor.
///
/// Mutant (run, then restored): `settle` hands the classifier an empty
/// `own_nodes` set, so three nodes meet the floor.
#[test]
fn floor_ignores_node_the_verifier_runs() -> TestResult {
    let log = incept(0xa1, 0xa2, 0xa3)?;
    let (a, b, mine) = (url("a")?, url("b")?, url("mine")?);
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b, &mine], &log)?;
    let query = ResolutionQuery {
        verifier_runs: HashSet::from([mine.clone()]),
        ..first_contact(log.identifier, &[a.clone(), b.clone(), mine.clone()])
    };
    let settled = resolve(&query, &net, None, None)?;
    assert_eq!(settled.outcome.verdict, below_floor(2, 2));
    assert_eq!(
        settled.outcome.sources.exhausted,
        vec![a.clone(), b.clone()]
    );
    assert_eq!(settled.outcome.sources.nodes_reached, vec![a, b, mine]);
    Ok(())
}

/// Criterion 8: a verifier holding an accepted baseline adopts an
/// extension one listed node serves, and records `SingleNode` whatever the
/// earlier resolution recorded.
///
/// Mutant (run, then restored): `settle` assigns `recorded` to an
/// `Adopted` verdict, so the adoption records `FloorRead`.
#[test]
fn held_baseline_single_node() -> TestResult {
    let log = incept(0xb1, 0xb2, 0xb3)?;
    let nodes = [url("a")?, url("b")?, url("c")?];
    let mut net = Net::default();
    serve_log(&mut net, &[&nodes[0], &nodes[1], &nodes[2]], &log)?;
    let first = resolve(&first_contact(log.identifier, &nodes), &net, None, None)?;
    assert_eq!(
        first.outcome.sources.head_provenance,
        HeadProvenance::FloorRead
    );
    let held = first.retention.ok_or("an adoption retains a set")?;

    let extended = log.rotate(0xb4)?;
    let mut later = Net::default();
    serve_log(&mut later, &[&nodes[0]], &extended)?;
    let settled = resolve(
        &first_contact(extended.identifier, &nodes[..1]),
        &later,
        Some(&held),
        Some(HeadProvenance::FloorRead),
    )?;
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Adopted {
            head: extended.head,
            baseline_decreased: false
        }
    );
    assert_eq!(
        settled.outcome.sources.head_provenance,
        HeadProvenance::SingleNode
    );
    Ok(())
}

/// A verdict that adopts no head carries the provenance the verifier
/// recorded, and `SingleNode` where it recorded none: every node failing
/// leaves `Inconclusive{MissingEvents}` naming each node, with no node
/// reached.
///
/// Mutant (run, then restored): `settle` assigns `SingleNode` to every
/// verdict but `Adopted`, so the recorded `FloorRead` is lost.
#[test]
fn unadopting_verdict_carries_recorded_provenance() -> TestResult {
    let log = incept(0xc1, 0xc2, 0xc3)?;
    let nodes = [url("a")?, url("b")?, url("c")?];
    let mut net = Net::default();
    serve_log(&mut net, &[&nodes[0], &nodes[1], &nodes[2]], &log)?;
    let held = resolve(&first_contact(log.identifier, &nodes), &net, None, None)?
        .retention
        .ok_or("an adoption retains a set")?;
    for node in &nodes {
        net.set(node, Behaviour::Unreachable);
    }
    let failed = ResolutionVerdict::Inconclusive {
        cause: InconclusiveCause::MissingEvents {
            range: SequenceRange {
                from: Some(1),
                to: None,
            },
            failed_sources: nodes.iter().map(|node| node.as_str().to_owned()).collect(),
        },
    };
    for (recorded, expected) in [
        (Some(HeadProvenance::FloorRead), HeadProvenance::FloorRead),
        (None, HeadProvenance::SingleNode),
    ] {
        let settled = resolve(
            &first_contact(log.identifier, &nodes),
            &net,
            Some(&held),
            recorded,
        )?;
        assert_eq!(settled.outcome.verdict, failed);
        assert_eq!(settled.outcome.sources.head_provenance, expected);
        assert_eq!(settled.outcome.sources.nodes_reached, Vec::<NodeUrl>::new());
        assert_eq!(settled.retention.as_ref(), Some(&held));
    }
    Ok(())
}

// --- The base identity (criteria 16 and 17) --------------------------------

/// The base identity, an inception by `BASE_ROOT`'s key, and that key.
fn base() -> TestResult<(Identity, CompositeSigningKey)> {
    Ok((incept(BASE_ROOT, BASE_ACTIVE, BASE_NEXT)?, key(BASE_ROOT)?))
}

/// The root signer group every event here names: index 0, composite.
fn root_group() -> SignerGroup {
    SignerGroup {
        indices: vec![0],
        algorithms: vec![SigningAlgorithm::MlDsa87EcdsaP384Sha512],
    }
}

fn entry(key: &CompositePublicKey, role: EntryRole, condition: KeyCondition) -> SnapshotEntry {
    SnapshotEntry {
        key_id: *key.key_id().as_bytes(),
        role,
        condition,
        compromised_from: 0,
        custody_type: CustodyType::Passkey,
        key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
    }
}

const fn snapshot(keys: Vec<SnapshotEntry>) -> KeyStateSnapshot {
    KeyStateSnapshot {
        root_threshold: 1,
        keys,
        service_key_role: KeyRole::Active,
        delegator: Identifier::ZERO,
    }
}

/// `BE32(len) ‖ signed preimage ‖ root signature` over `preimage`, the
/// signature the root's composite one over the whole signed preimage under
/// `Root` (§9.7.4.2), and the event's digest, `SHA-256(signed preimage)`.
fn signed_unit(
    preimage: &EventPreimage,
    root: &CompositeSigningKey,
) -> TestResult<(Vec<u8>, [u8; 32])> {
    let signed = encode_preimage(preimage)?.signed_preimage();
    let digest: [u8; 32] = Sha256::digest(&signed).into();
    let signature = IndexedSignature::from(ScpSignature::from_composite(
        &root.sign(&signed, SignatureContext::Root)?,
    )?);
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&signed);
    unit.extend_from_slice(signature.as_bytes());
    Ok((unit, digest))
}

/// C16 on the base (R3 indicator A26): a `KeyState` at sequence 1 whose
/// snapshot lists the base's root and `LEGAL_ACTIVE`'s key `Current`, the
/// base's `#active` key `Superseded`, and a second `Current` `#active` key,
/// `SECOND_ACTIVE`'s. The base's root signs it.
fn c16_on_base(base: &Identity, root: &CompositeSigningKey) -> TestResult<Vec<u8>> {
    let legal = public_key(LEGAL_ACTIVE)?;
    let second = public_key(SECOND_ACTIVE)?;
    let preimage = EventPreimage::key_state(KeyStateFields {
        identifier: base.identifier,
        sequence: 1,
        predecessor_digest: base.head,
        root_group: root_group(),
        key_state: snapshot(vec![
            entry(
                &root.public_key(),
                EntryRole::RootMember,
                KeyCondition::Current,
            ),
            entry(&legal, EntryRole::Active, KeyCondition::Current),
            entry(
                &public_key(BASE_ACTIVE)?,
                EntryRole::Active,
                KeyCondition::Superseded,
            ),
            entry(&second, EntryRole::Active, KeyCondition::Current),
        ]),
        seals: Vec::new(),
        installed_keys: vec![legal, second],
    });
    Ok(signed_unit(&preimage, root)?.0)
}

/// Serves the base's frame, then one frame at sequence 1 per unit of
/// `at_one`, at each of `nodes`.
fn serve_on_base(
    net: &mut Net,
    nodes: &[NodeUrl],
    base: &Identity,
    at_one: &[&[u8]],
) -> TestResult {
    let inception = frames(&base.identifier, base.units())?;
    for node in nodes {
        net.serve(node, &base.identifier, &inception);
        for unit in at_one {
            net.serve(
                node,
                &base.identifier,
                &[encode_key_event_frame(&base.identifier, 1, &[*unit])?],
            );
        }
    }
    Ok(())
}

/// Criterion 16 (§9.7.4.2 R3, R14): nodes that store frames without the
/// §9.10.12 admission check serve [the base, C16 on the base, the legal
/// `KeyState` that installs `LEGAL_ACTIVE`'s `#active` key]; the illegal
/// `KeyState` is discarded and the legal one fills sequence 1.
///
/// Mutant (run, then restored): `Served::read` in
/// `crates/scp-kel/src/verdict.rs` reads a validation with any discard as
/// an invalid inception, so the verdict is `Invalid`.
#[test]
fn resolve_skips_illegal_c16() -> TestResult {
    let (base, root) = base()?;
    let c16 = c16_on_base(&base, &root)?;
    let legal = base
        .clone()
        .rotate_to(public_key(LEGAL_ACTIVE)?, KeyCondition::Superseded)?;
    let legal_unit = legal.units().last().ok_or("no event at sequence 1")?;
    let nodes = [url("a")?, url("b")?, url("c")?];
    let mut net = Net::default();
    serve_on_base(&mut net, &nodes, &base, &[&c16, legal_unit])?;
    let settled = resolve(&first_contact(base.identifier, &nodes), &net, None, None)?;
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Adopted {
            head: unit_digest(legal_unit)?,
            baseline_decreased: false
        }
    );
    let state = key_state(&settled)?;
    assert_eq!(state.head_sequence(), 1);
    assert_eq!(
        listed_as(state, &key_id(LEGAL_ACTIVE)?, EntryRole::Active),
        Some(KeyCondition::Current)
    );
    Ok(())
}

/// Criterion 16: [the base, C16 on the base] alone returns the base's key
/// state, and no `Invalid`.
///
/// Mutant: as [`resolve_skips_illegal_c16`].
#[test]
fn resolve_base_alone_after_c16() -> TestResult {
    let (base, root) = base()?;
    let c16 = c16_on_base(&base, &root)?;
    let nodes = [url("a")?, url("b")?, url("c")?];
    let mut net = Net::default();
    serve_on_base(&mut net, &nodes, &base, &[&c16])?;
    let settled = resolve(&first_contact(base.identifier, &nodes), &net, None, None)?;
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Adopted {
            head: base.head,
            baseline_decreased: false
        }
    );
    assert_eq!(key_state(&settled)?.head_sequence(), 0);
    Ok(())
}

/// Criterion 17 (§9.7.4.2 R6, R7): two legal `KeyState`s at sequence 1,
/// each signed by the base's root, tie, so the verdict is `Contested` with
/// no key state, and both heads are unadopted.
///
/// Mutants (each run, then restored): the classifier's tie arm in
/// `crates/scp-kel/src/verdict.rs` adopts the tied chain with the lower
/// head digest, so the verdict is `Adopted`; and `unadopted_heads` returns
/// no head.
#[test]
fn resolve_contested_two_keystates_at_one() -> TestResult {
    let (base, _) = base()?;
    let first = base.clone().rotate(0x62)?;
    let second = base.clone().rotate(0x63)?;
    let first_unit = first.units().last().ok_or("no event at sequence 1")?;
    let second_unit = second.units().last().ok_or("no event at sequence 1")?;
    let nodes = [url("a")?, url("b")?, url("c")?];
    let mut net = Net::default();
    serve_on_base(&mut net, &nodes, &base, &[first_unit, second_unit])?;
    let settled = resolve(&first_contact(base.identifier, &nodes), &net, None, None)?;
    let mut heads = vec![unit_digest(first_unit)?, unit_digest(second_unit)?];
    heads.sort_unstable();
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank3Pending,
            heads: heads.clone(),
            shared_prefix_head: base.head,
            fork_position: 1,
            residue: 0,
        }
    );
    assert_eq!(settled.outcome.key_state, None);
    assert_eq!(settled.outcome.unadopted_heads, heads);
    Ok(())
}

// --- The port (criterion 13) -----------------------------------------------

/// Criterion 13: every node query goes through the `NodeListSource` port,
/// once per distinct node of the fallback set, the own nodes and the
/// bootstrap nodes, each at `SHA-256("scp:did:" ‖ identifier)`, and the
/// first page of each walk carries no cursor.
///
/// Mutant (run, then restored): `ResolutionQuery::walks` reads the
/// service-record routing id, so no query names the key-event address.
#[test]
fn resolve_core_uses_node_list_source_port() -> TestResult {
    let log = incept(0xd1, 0xd2, 0xd3)?;
    let (a, b, own, boot) = (url("a")?, url("b")?, url("own")?, url("boot")?);
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b, &own, &boot], &log)?;
    let query = ResolutionQuery {
        own: vec![own.clone(), a.clone()],
        bootstrap: vec![boot.clone()],
        ..first_contact(log.identifier, &[a.clone(), b.clone()])
    };
    let settled = resolve(&query, &net, None, None)?;
    let routing = did_routing(&log.identifier);
    let queries = net.queries()?;
    assert!(queries.iter().all(|(_, page)| page.routing_id == routing));
    let mut first_pages: Vec<String> = queries
        .iter()
        .filter(|(_, page)| page.after.is_none())
        .map(|(node, _)| node.clone())
        .collect();
    first_pages.sort();
    let mut expected: Vec<String> = [&a, &b, &own, &boot]
        .iter()
        .map(|node| node.as_str().to_owned())
        .collect();
    expected.sort();
    assert_eq!(first_pages, expected);
    assert_eq!(settled.outcome.sources.nodes_reached.len(), expected.len());
    Ok(())
}

// --- Raw input to the frame decoder ----------------------------------------

/// Each node serves a truncated frame, a frame with a trailing byte and a
/// frame whose version byte is the service record's, before the log's
/// frames: the decoder drops each, the source still reads to exhaustion,
/// and three such nodes meet the floor.
///
/// Mutant (run, then restored): a source whose blobs include one the
/// decoder refuses adds no unit at all, so no source serves a chain.
#[test]
fn resolve_drops_undecodable_frames() -> TestResult {
    let log = incept(0xe1, 0xe2, 0xe3)?.rotate(0xe4)?;
    let framed = frames(&log.identifier, log.units())?;
    let whole = framed.first().ok_or("no frame")?;
    let truncated = whole.get(..whole.len() - 1).ok_or("empty frame")?.to_vec();
    let mut trailing = whole.clone();
    trailing.push(0);
    let mut other_kind = whole.clone();
    *other_kind.first_mut().ok_or("empty frame")? = 0x05;
    let nodes = [url("a")?, url("b")?, url("c")?];
    let mut net = Net::default();
    for node in &nodes {
        net.serve(
            node,
            &log.identifier,
            &[truncated.clone(), trailing.clone(), other_kind.clone()],
        );
        net.serve(node, &log.identifier, &framed);
    }
    let settled = resolve(&first_contact(log.identifier, &nodes), &net, None, None)?;
    assert_eq!(
        settled.outcome.verdict,
        ResolutionVerdict::Adopted {
            head: log.head,
            baseline_decreased: false
        }
    );
    assert_eq!(settled.outcome.sources.exhausted, nodes.to_vec());
    assert_eq!(settled.outcome.sources.unexhausted, Vec::<NodeUrl>::new());
    Ok(())
}

/// A node that serves the resolved identity's own units in frames whose
/// unsigned field names another identifier serves nothing at this routing
/// id (§9.10.12), so it counts toward no floor and two honest nodes stay
/// below it.
///
/// Mutant (run, then restored): `units_of` drops its identifier filter, so
/// the relabelled frames count as a third exhausted source and the verdict
/// is `Adopted`.
#[test]
fn resolve_drops_frames_labelled_for_another_identifier() -> TestResult {
    let log = incept(0x91, 0x92, 0x93)?;
    let other = incept(0x94, 0x95, 0x96)?;
    let (a, b, c) = (url("a")?, url("b")?, url("c")?);
    let mut net = Net::default();
    serve_log(&mut net, &[&a, &b], &log)?;
    net.serve(
        &c,
        &log.identifier,
        &frames(&other.identifier, log.units())?,
    );
    let settled = resolve(
        &first_contact(log.identifier, &[a.clone(), b.clone(), c.clone()]),
        &net,
        None,
        None,
    )?;
    assert_eq!(settled.outcome.verdict, below_floor(2, 3));
    assert_eq!(settled.outcome.sources.exhausted, vec![a, b]);
    Ok(())
}
