//! A `scp-node` full node that fails after it opened every store exits 1
//! through `main`, which shuts the runtime down and fences the connection
//! pool before the process exits (persistence spec §17.6, Connections at
//! Process Exit). `SCP_NODE_DHT_MODE=disabled` is the failure: the full node
//! refuses it only after its blob, root, custody, and push stores are open.

#![allow(clippy::expect_used, clippy::panic)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Runs of the binary.
const RUNS: usize = 50;
/// Runs at once.
const PARALLEL: usize = 8;

/// Starts one `scp-node` full node over stores under a fresh directory in
/// `parent`, and returns the child with the directory that holds its stores.
fn start(parent: &std::path::Path) -> (std::process::Child, std::path::PathBuf) {
    let dir = tempfile::tempdir_in(parent).expect("tempdir").keep();
    let child = Command::new(env!("CARGO_BIN_EXE_scp-node"))
        .current_dir(&dir)
        .env("SCP_RELAY_URL", "wss://relay.example/scp/v1")
        .env("SCP_RELAY_PUSH_PLATFORMS", "none")
        .env("SCP_NODE_DOMAIN", "example.com")
        .env("SCP_NODE_BIND_ADDR", "127.0.0.1:0")
        .env("SCP_RELAY_BIND_ADDR", "127.0.0.1:0")
        .env("SCP_RELAY_STORAGE_BACKEND", "sqlite")
        .env("SCP_RELAY_STORAGE_PATH", dir.join("blobs.db"))
        .env("SCP_STORAGE_PATH", dir.join("node-storage"))
        .env("SCP_NODE_DHT_MODE", "disabled")
        .env_remove("SCP_STORAGE_KEY")
        .env_remove("RUST_LOG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scp-node");
    (child, dir)
}

/// Every run exits 1 with no signal, within 30 seconds, after the stores
/// opened.
#[test]
fn a_full_node_that_fails_after_its_stores_open_exits_1() {
    let parent = tempfile::tempdir().expect("tempdir");
    let mut failures = Vec::new();
    for first in (0..RUNS).step_by(PARALLEL) {
        let started: Vec<_> = (first..(first + PARALLEL).min(RUNS))
            .map(|_| start(parent.path()))
            .collect();
        for (mut child, dir) in started {
            let deadline = Instant::now() + Duration::from_secs(30);
            while child.try_wait().expect("try_wait").is_none() {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("scp-node did not exit within 30 seconds");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let out = child.wait_with_output().expect("collect scp-node output");
            let stderr = String::from_utf8_lossy(&out.stderr);
            if out.status.code() != Some(1) {
                failures.push(format!("{:?}: {stderr}", out.status));
            }
            for store in [
                "blobs.db",
                "node-storage/scp.db",
                "node-storage/custody/scp.db",
            ] {
                assert!(
                    dir.join(store).exists(),
                    "{store} was not opened before the failure: {stderr}"
                );
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {RUNS} runs did not exit 1; the first: {}",
        failures.len(),
        failures.first().map_or("", String::as_str)
    );
}
