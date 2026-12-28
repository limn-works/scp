//! The browser reader's two deadlines (`09-security-model.md` §9.18.17,
//! §9.7.4.2 R9) on the native host and on wasm32: each test runs as a
//! native `#[test]` and as a `#[wasm_bindgen_test]` under `wasm-pack test`.
//!
//! The client sleeps on a `ManualTimer`, whose virtual time moves only
//! when a test advances it, and its node sockets go to a scripted node
//! whose answers the test hands to `ScpClient::handle_node_frame`. The
//! page deadline runs from the send and no received frame restarts it;
//! the walk bound runs on the timer's clock from the walk's first query.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use scp_client::testing::ManualTimer;
use scp_client::{
    LocalSigner, MemoryStorage, NodeListTimer, NodeSocketId, NodeSocketPort, RelaySink, ScpClient,
    ScpClientConfig,
};
use scp_clock::TestClock;
use scp_did::NodeUrl;
use scp_kel::constants::SELF_OBSERVATION_INTERVAL;
use scp_protocol::node::{NodeListPointer, NodeListPointerConfig, PAGE_DEADLINE, WALK_DEADLINE};
use scp_relay_client::{ClientMessage, NodeEvent, RelayMessage};
use sha2::{Digest, Sha256};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const NODE: &str = "wss://n.example.com/scp/v1";
const GENESIS: [u8; 32] = [0x47; 32];
/// The time the slow node takes to answer: just inside the page deadline.
const SLOW: Duration = Duration::from_secs(29);
const INTERVAL: Duration = Duration::from_secs(SELF_OBSERVATION_INTERVAL);

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How the scripted node answers a QUERY.
#[derive(Clone, Copy)]
enum Answer {
    /// One `query_complete` EVENT for a `ref` no page carries.
    Unrelated,
    /// The next 100 of `blobs` junk BLOBs after the cursor, then the count.
    Pages { blobs: u16 },
}

/// The scripted node: every QUERY it took, and the frames it queued for
/// the test to hand over, each with its socket.
struct Node {
    answer: Answer,
    queries: Mutex<usize>,
    outbox: Mutex<Vec<(NodeSocketId, Vec<u8>)>>,
    closes: Mutex<Vec<NodeSocketId>>,
}

impl Node {
    fn new(answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            answer,
            queries: Mutex::new(0),
            outbox: Mutex::new(Vec::new()),
            closes: Mutex::new(Vec::new()),
        })
    }

    fn queries(&self) -> usize {
        *locked(&self.queries)
    }

    fn take_outbox(&self) -> Vec<(NodeSocketId, Vec<u8>)> {
        std::mem::take(&mut *locked(&self.outbox))
    }

    fn answer(&self, frame: &[u8]) -> TestResult<Vec<Vec<u8>>> {
        let ClientMessage::Query {
            ref_id,
            routing_id,
            since,
            after_blob,
            ..
        } = ClientMessage::from_bytes(frame)?
        else {
            return Err("the scripted node takes QUERY only".into());
        };
        *locked(&self.queries) += 1;
        let blobs = match self.answer {
            Answer::Unrelated => return Ok(vec![unrelated_frame()?]),
            Answer::Pages { blobs } => blobs,
        };
        let after = since.zip(after_blob);
        let mut frames = Vec::new();
        let mut count = 0u32;
        for at in 0..blobs {
            let blob = at.to_be_bytes().to_vec();
            let blob_id: [u8; 32] = Sha256::digest(&blob).into();
            let stored_at = u64::from(at);
            if after.is_some_and(|after| (stored_at, blob_id) <= after) {
                continue;
            }
            if count == 100 {
                break;
            }
            count += 1;
            frames.push(
                RelayMessage::Blob {
                    routing_id,
                    blob_id,
                    recipient_hint: None,
                    blob_ttl: None,
                    stored_at,
                    blob,
                }
                .to_bytes()?,
            );
        }
        frames.push(
            RelayMessage::Event {
                ref_id,
                event: NodeEvent::QueryComplete { count },
            }
            .to_bytes()?,
        );
        Ok(frames)
    }
}

/// A `query_complete` EVENT for a `ref` no page carries.
fn unrelated_frame() -> TestResult<Vec<u8>> {
    Ok(RelayMessage::Event {
        ref_id: Some("unrelated".to_owned()),
        event: NodeEvent::QueryComplete { count: 0 },
    }
    .to_bytes()?)
}

struct Socket {
    node: Arc<Node>,
    id: NodeSocketId,
}

impl RelaySink for Socket {
    fn send(&self, frame: Vec<u8>) -> Result<(), String> {
        let frames = self.node.answer(&frame).map_err(|e| e.to_string())?;
        locked(&self.node.outbox).extend(frames.into_iter().map(|frame| (self.id, frame)));
        Ok(())
    }
}

struct Port(Arc<Node>);

impl NodeSocketPort for Port {
    fn open(&self, _url: &NodeUrl, socket: NodeSocketId) -> Result<Arc<dyn RelaySink>, String> {
        Ok(Arc::new(Socket {
            node: Arc::clone(&self.0),
            id: socket,
        }))
    }

    fn close(&self, socket: NodeSocketId) {
        locked(&self.0.closes).push(socket);
    }
}

struct NoParticipantSocket;

impl RelaySink for NoParticipantSocket {
    fn send(&self, _frame: Vec<u8>) -> Result<(), String> {
        Err("no participant socket".to_owned())
    }
}

/// A client under a pointer naming `NODE`, whose node sockets reach `node`
/// and whose cadence and deadlines run on `timer`.
fn client(node: &Arc<Node>, timer: &Arc<ManualTimer>) -> TestResult<ScpClient> {
    let pointer = NodeListPointer::with_any_address(NodeListPointerConfig {
        genesis_hash: GENESIS,
        bootstrap: vec![NodeUrl::new(NODE)?],
        min_list_sequence: 1,
    })?;
    Ok(ScpClient::with_node_list_pointer(
        ScpClientConfig {
            signer: Arc::new(LocalSigner::active(
                "did:key:z6MkNodeListDeadlineFixtureAAAAAAAAAAAAAA",
            )),
            storage: Arc::new(MemoryStorage::new()),
            clock: Arc::new(TestClock::new(1_800_000_000)),
            relay_sink: Arc::new(NoParticipantSocket),
            node_sockets: Arc::new(Port(Arc::clone(node))),
            timer: Arc::clone(timer) as Arc<dyn NodeListTimer>,
        },
        pointer,
    )?)
}

/// How many sleeps of the cadence's interval `timer` was asked for.
fn interval_sleeps(timer: &ManualTimer) -> usize {
    timer
        .sleeps()
        .into_iter()
        .filter(|sleep| *sleep == INTERVAL)
        .count()
}

/// A node that sends a frame answering no page inside every page deadline
/// is dropped at the deadline counted from the send: the refresh ends, the
/// cadence sleeps its interval, and the next interval refreshes again.
///
/// Mutant: the reader restarts the page's deadline on each received frame,
/// so the page never passes it and the cadence never sleeps.
#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn a_chattering_node_is_dropped_at_the_page_deadline() -> TestResult {
    let node = Node::new(Answer::Unrelated);
    let timer = Arc::new(ManualTimer::default());
    let client = client(&node, &timer)?;
    assert_eq!(timer.run(), 1);
    assert_eq!(node.queries(), 1);
    let queued = node.take_outbox();
    let socket = queued.first().ok_or("the node queued no frame")?.0;
    for (socket, frame) in queued {
        client.handle_node_frame(socket, &frame)?;
    }
    timer.advance(SLOW);
    client.handle_node_frame(socket, &unrelated_frame()?)?;
    assert_eq!(timer.run(), 1);
    assert_eq!(interval_sleeps(&timer), 0, "the page is still in flight");
    timer.advance(PAGE_DEADLINE.saturating_sub(SLOW));
    assert_eq!(timer.run(), 1);
    assert_eq!(interval_sleeps(&timer), 1, "the page passed its deadline");
    assert_eq!(timer.failures(), [] as [scp_client::NodeListReadError; 0]);
    assert_eq!(locked(&node.closes).len(), 1);
    timer.advance(INTERVAL);
    assert_eq!(timer.run(), 1);
    assert_eq!(node.queries(), 2, "the next interval refreshed");
    Ok(())
}

/// A node that answers each page 29 seconds after it is asked, inside the
/// page deadline, is dropped at the walk deadline: four pages answered
/// spend 116 s, the fifth gets the 4 s left and passes them, and the
/// refresh ends with the cadence asleep.
///
/// Mutant: the run gives every page the whole page deadline, so the fifth
/// page is answered and the walk reads on.
#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn a_slow_node_is_dropped_at_the_walk_deadline() -> TestResult {
    let node = Node::new(Answer::Pages { blobs: 700 });
    let timer = Arc::new(ManualTimer::default());
    let client = client(&node, &timer)?;
    let mut answered = 0;
    while timer.run() == 1 && interval_sleeps(&timer) == 0 {
        let frames = node.take_outbox();
        timer.advance(SLOW);
        if timer.run() == 1 && interval_sleeps(&timer) == 0 {
            for (socket, frame) in frames {
                client.handle_node_frame(socket, &frame)?;
            }
            answered += 1;
        }
        if answered > 10 {
            return Err("the walk ran past its deadline".into());
        }
    }
    assert_eq!(answered, 4);
    assert_eq!(node.queries(), 5);
    assert!(SLOW * 4 < WALK_DEADLINE && SLOW * 5 > WALK_DEADLINE);
    assert_eq!(interval_sleeps(&timer), 1);
    assert_eq!(timer.failures(), [] as [scp_client::NodeListReadError; 0]);
    Ok(())
}
