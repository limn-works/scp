//! The browser's node-list surface (`09-security-model.md` §9.6.3 "The
//! fetch", §9.6.4).
//!
//! It holds the held list and a refresh report as JS objects, the
//! `JsNodeSocketPort` extern the TypeScript SDK implements over the browser
//! `WebSocket`, and the timer the client's refresh cadence runs on.
//!
//! The port and the timer are wasm32-only, as every JS extern in this crate
//! is. The two report types and the end-string validator are pure, so the
//! native host tests read them.

use scp_client::{NodePageError, NodeSocketEnd};
use scp_kel::constants::RESOLUTION_SOURCE_DEADLINE_SECS;
use scp_protocol::node::{AcceptedNodeList, Refresh, RefreshOutcome};
use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
pub use wasm_impl::{JsNodeSocketPort, JsNodeSocketPortAdapter, WasmTimer};

/// The list a browser client holds (`09-security-model.md` §9.6.3).
#[wasm_bindgen]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmNodeList {
    sequence: u64,
    urls: Vec<String>,
}

#[wasm_bindgen]
impl WasmNodeList {
    /// The record's sequence.
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The record's node URLs, in ascending byte order.
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn urls(&self) -> Vec<String> {
        self.urls.clone()
    }
}

impl From<&AcceptedNodeList> for WasmNodeList {
    fn from(list: &AcceptedNodeList) -> Self {
        Self {
            sequence: list.sequence(),
            urls: list
                .urls()
                .iter()
                .map(|url| url.as_str().to_owned())
                .collect(),
        }
    }
}

/// What one node-list refresh did: its outcome and how many records it
/// refused, reads ended short, and operators resolved to no state.
#[wasm_bindgen]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmNodeListRefresh {
    outcome: &'static str,
    sequence: Option<u64>,
    dropped: Option<u64>,
    rejected: u32,
    unexhausted: u32,
    unresolved: u32,
}

/// `len` as a `u32` count; a count past `u32::MAX` reads as `u32::MAX`.
fn count(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

impl From<&Refresh<NodePageError>> for WasmNodeListRefresh {
    fn from(refresh: &Refresh<NodePageError>) -> Self {
        let (outcome, sequence, dropped) = match refresh.outcome {
            RefreshOutcome::Adopted { sequence, dropped } => ("adopted", Some(sequence), dropped),
            RefreshOutcome::Unchanged => ("unchanged", None, None),
            RefreshOutcome::NoneAccepted { dropped } => ("none-accepted", None, dropped),
        };
        Self {
            outcome,
            sequence,
            dropped,
            rejected: count(refresh.rejected.len()),
            unexhausted: count(refresh.unexhausted.len()),
            unresolved: count(refresh.unresolved.len()),
        }
    }
}

#[wasm_bindgen]
impl WasmNodeListRefresh {
    /// `"adopted"`, `"unchanged"` or `"none-accepted"`.
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn outcome(&self) -> String {
        self.outcome.to_owned()
    }

    /// The adopted record's sequence; `undefined` unless `outcome` is
    /// `"adopted"`.
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn sequence(&self) -> Option<u64> {
        self.sequence
    }

    /// The sequence of the held record the refresh dropped, if it dropped
    /// one.
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn dropped(&self) -> Option<u64> {
        self.dropped
    }

    /// How many record copies the refresh refused.
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn rejected(&self) -> u32 {
        self.rejected
    }

    /// How many reads ended short of exhaustion.
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn unexhausted(&self) -> u32 {
        self.unexhausted
    }

    /// How many operators resolved to no adopted state.
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn unresolved(&self) -> u32 {
        self.unresolved
    }
}

/// The end `end` names: `"closed"` or `"timeout"`, and nothing else.
#[must_use]
pub fn socket_end(end: &str) -> Option<NodeSocketEnd> {
    match end {
        "closed" => Some(NodeSocketEnd::Closed),
        "timeout" => Some(NodeSocketEnd::Timeout),
        _ => None,
    }
}

// The deadline below fits a `u32` count of milliseconds.
const _: () = assert!(RESOLUTION_SOURCE_DEADLINE_SECS <= u32::MAX as u64 / 1000);

/// The milliseconds a node socket may take to answer one page before the
/// embedder reports `"timeout"`.
///
/// It is `RESOLUTION_SOURCE_DEADLINE_SECS`
/// (`09-security-model.md` §9.18.17), so the TypeScript SDK holds no
/// protocol constant of its own.
#[must_use]
#[wasm_bindgen(js_name = "nodePageDeadlineMs")]
pub fn node_page_deadline_ms() -> u32 {
    u32::try_from(RESOLUTION_SOURCE_DEADLINE_SECS * 1000).unwrap_or(u32::MAX)
}

#[cfg(target_arch = "wasm32")]
mod wasm_impl {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::Duration;

    use scp_client::{NodeListReadError, NodeListTimer, NodeSocketId, NodeSocketPort, RelaySink};
    use scp_did::NodeUrl;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;

    use crate::socket::{JsSocket, JsSocketAdapter};

    #[wasm_bindgen]
    extern "C" {
        /// The TypeScript SDK's port to the browser's node sockets.
        pub type JsNodeSocketPort;

        /// Opens a `WebSocket` to `url` under the id `socket`, and returns
        /// the socket's send half. The SDK hands every frame that socket
        /// receives to `handleNodeFrame(socket, frame)` and its end to
        /// `nodeSocketEnded(socket, end)`.
        #[wasm_bindgen(method, catch, js_name = "open")]
        fn open(this: &JsNodeSocketPort, url: String, socket: u64) -> Result<JsSocket, JsValue>;

        /// Closes the socket opened under `socket`.
        #[wasm_bindgen(method, js_name = "close")]
        fn close(this: &JsNodeSocketPort, socket: u64);

        #[wasm_bindgen(js_name = "setTimeout")]
        fn set_timeout(handler: &js_sys::Function, millis: f64) -> JsValue;
    }

    /// Adapts an injected [`JsNodeSocketPort`] to the client's
    /// [`NodeSocketPort`].
    pub struct JsNodeSocketPortAdapter {
        inner: JsNodeSocketPort,
    }

    impl JsNodeSocketPortAdapter {
        /// Wraps an injected [`JsNodeSocketPort`].
        #[must_use]
        pub fn new(inner: JsNodeSocketPort) -> Self {
            Self { inner }
        }
    }

    // SAFETY: the single-thread justification of `socket::JsSocketAdapter`:
    // the wrapped handle is a JS-heap index that never crosses a worker
    // agent under the single-tab driver model. Compiled only for wasm32.
    unsafe impl Send for JsNodeSocketPortAdapter {}
    // SAFETY: as above.
    unsafe impl Sync for JsNodeSocketPortAdapter {}

    impl NodeSocketPort for JsNodeSocketPortAdapter {
        fn open(&self, url: &NodeUrl, socket: NodeSocketId) -> Result<Arc<dyn RelaySink>, String> {
            self.inner
                .open(url.as_str().to_owned(), socket.get())
                .map(|socket| Arc::new(JsSocketAdapter::new(socket)) as Arc<dyn RelaySink>)
                .map_err(|error| {
                    error
                        .as_string()
                        .unwrap_or_else(|| "JsNodeSocketPort.open threw".to_owned())
                })
        }

        fn close(&self, socket: NodeSocketId) {
            self.inner.close(socket.get());
        }
    }

    /// The browser timer: sleeps over the global `setTimeout`, runs tasks
    /// with `spawn_local`, and writes a cadence failure to the console
    /// with its code. It is built inside wasm, as `WasmClock` is, so no
    /// caller injects it.
    #[derive(Debug, Default)]
    pub struct WasmTimer;

    impl NodeListTimer for WasmTimer {
        fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
            let millis = duration.as_secs_f64() * 1000.0;
            let promise = js_sys::Promise::new(&mut |resolve, _reject| {
                drop(set_timeout(&resolve, millis));
            });
            Box::pin(async move {
                // `setTimeout` resolves the promise and never rejects it.
                drop(JsFuture::from(promise).await);
            })
        }

        fn spawn(&self, task: Pin<Box<dyn Future<Output = ()>>>) {
            wasm_bindgen_futures::spawn_local(task);
        }

        fn refresh_failed(&self, error: &NodeListReadError) {
            let error = scp_client::ClientError::from(error.clone());
            web_sys::console::error_1(&JsValue::from_str(&format!(
                "[{}] the node-list refresh failed: {error}",
                crate::error::error_code(&error)
            )));
        }
    }
}
