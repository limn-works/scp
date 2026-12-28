//! The browser node-list surface on the native host (`09-security-model.md`
//! §9.6.3, §9.6.4): the reader arm through `from_client` over a driver under a test pointer, the
//! report the refresh export resolves to, the held-list getter, the two
//! node-socket inputs, and the close. A `JsValue` cannot be built
//! off wasm32, so the `Err` arms run in `src/lib.rs`'s wasm-bindgen tests.
#![cfg(not(target_arch = "wasm32"))]

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use scp_client::testing::{ClosedNodeSockets, ManualTimer};
use scp_client::{ClientError, LocalSigner, MemoryStorage, RelaySink, ScpClient, ScpClientConfig};
use scp_client_wasm::WasmScpClient;
use scp_clock::TestClock;
use scp_did::NodeUrl;
use scp_protocol::node::{NodeListPointer, NodeListPointerConfig};
use scp_relay_client::RelayMessage;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const NODE: &str = "wss://n.example.com/scp/v1";

struct NoParticipantSocket;

impl RelaySink for NoParticipantSocket {
    fn send(&self, _frame: Vec<u8>) -> Result<(), String> {
        Err("no participant socket".to_owned())
    }
}

fn config(sockets: &Arc<ClosedNodeSockets>, timer: &Arc<ManualTimer>) -> ScpClientConfig {
    ScpClientConfig {
        signer: Arc::new(LocalSigner::active(
            "did:key:z6MkNodeListSurfaceFixtureAAAAAAAAAAAAAAAA",
        )),
        storage: Arc::new(MemoryStorage::new()),
        clock: Arc::new(TestClock::new(1_800_000_000)),
        relay_sink: Arc::new(NoParticipantSocket),
        node_sockets: Arc::clone(sockets) as Arc<dyn scp_client::NodeSocketPort>,
        timer: Arc::clone(timer) as Arc<dyn scp_client::NodeListTimer>,
    }
}

/// A pointer naming `NODE`, a host name, so it skips the address rules.
fn pointer() -> TestResult<NodeListPointer> {
    Ok(NodeListPointer::with_any_address(NodeListPointerConfig {
        genesis_hash: [0x47; 32],
        bootstrap: vec![NodeUrl::new(NODE)?],
        min_list_sequence: 1,
    })?)
}

fn ready<F: Future>(future: F) -> TestResult<F::Output> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err("the future waits".into()),
    }
}

/// Under a pointer the surface client has a reader: its cadence is
/// spawned, the refresh the export runs reads the bootstrap node (whose
/// socket this port refuses), and it resolves to a report of no accepted
/// record with that read short, not to `null`; the held list stays
/// `undefined`.
///
/// Mutant: `refresh_node_list_report` maps every report to `None`.
#[test]
fn the_pointer_arm_reports_its_refresh() -> TestResult {
    let sockets = Arc::new(ClosedNodeSockets::default());
    let timer = Arc::new(ManualTimer::default());
    let client = WasmScpClient::from_client(ScpClient::with_node_list_pointer(
        config(&sockets, &timer),
        pointer()?,
    )?);
    assert_eq!(timer.spawned(), 1);
    let report =
        ready(client.refresh_node_list_report())??.ok_or("the refresh resolved to null")?;
    assert_eq!(report.outcome(), "none-accepted");
    assert_eq!(report.sequence(), None);
    assert!(report.unexhausted() >= 1);
    assert!(sockets.opens() >= 1);
    assert!(client.node_list().is_none());
    Ok(())
}

/// `handleNodeFrame` takes a frame that decodes as a node frame and that
/// no page awaits, and `nodeSocketEnded` takes a socket the client never
/// opened: both return without effect.
#[test]
fn the_node_socket_inputs_take_well_formed_values() -> TestResult {
    let sockets = Arc::new(ClosedNodeSockets::default());
    let timer = Arc::new(ManualTimer::default());
    let client = WasmScpClient::from_client(ScpClient::with_node_list_pointer(
        config(&sockets, &timer),
        pointer()?,
    )?);
    let pong = RelayMessage::Pong { ts: 1 }.to_bytes()?;
    assert!(client.handle_node_frame(7, pong).is_ok());
    client.node_socket_ended(7);
    assert!(client.node_list().is_none());
    Ok(())
}

/// `close` on the surface client: the refresh the export runs afterwards
/// fails with `ClientClosed` (`[SCP-CTX-2159]`) and opens no socket.
///
/// Mutant: the export's `close` does not reach `ScpClient::close`.
#[test]
fn a_closed_surface_client_refreshes_nothing() -> TestResult {
    let sockets = Arc::new(ClosedNodeSockets::default());
    let timer = Arc::new(ManualTimer::default());
    let client = WasmScpClient::from_client(ScpClient::with_node_list_pointer(
        config(&sockets, &timer),
        pointer()?,
    )?);
    client.close();
    assert!(matches!(
        ready(client.refresh_node_list_report())?,
        Err(ClientError::ClientClosed)
    ));
    assert_eq!(sockets.opens(), 0);
    assert_eq!(timer.run(), 0, "the cadence's task ended");
    Ok(())
}
