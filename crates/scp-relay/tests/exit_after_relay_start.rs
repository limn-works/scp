//! A `scp-relay` that fails after its relay started exits 1 through `main`,
//! which shuts the runtime down and fences the connection pool before the
//! process exits (persistence spec §17.6, Connections at Process Exit). An
//! unparsable `SCP_RELAY_METRICS_PORT` is the failure: the relay reads it only
//! after its `SQLite` blob store is open and its relay is listening.

#![allow(clippy::expect_used, clippy::panic)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Runs of the binary.
const RUNS: usize = 50;
/// Runs at once.
const PARALLEL: usize = 8;

/// Starts one `scp-relay` over a blob store in a fresh directory in `parent`,
/// and returns the child with the store's path.
fn start(parent: &std::path::Path) -> (std::process::Child, std::path::PathBuf) {
    let dir = tempfile::tempdir_in(parent).expect("tempdir").keep();
    let db = dir.join("blobs.db");
    let child = Command::new(env!("CARGO_BIN_EXE_scp-relay"))
        .current_dir(&dir)
        .env("SCP_RELAY_URL", "wss://relay.example/scp/v1")
        .env("SCP_RELAY_PUSH_PLATFORMS", "none")
        .env("SCP_RELAY_BIND_ADDR", "127.0.0.1:0")
        .env("SCP_RELAY_STORAGE_BACKEND", "sqlite")
        .env("SCP_RELAY_STORAGE_PATH", &db)
        .env("SCP_RELAY_METRICS_PORT", "x")
        .env_remove("RUST_LOG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scp-relay");
    (child, db)
}

/// Every run exits 1 with no signal, within 30 seconds, after the blob store
/// opened.
#[test]
fn a_relay_that_fails_after_it_started_exits_1() {
    let parent = tempfile::tempdir().expect("tempdir");
    let mut failures = Vec::new();
    for first in (0..RUNS).step_by(PARALLEL) {
        let started: Vec<_> = (first..(first + PARALLEL).min(RUNS))
            .map(|_| start(parent.path()))
            .collect();
        for (mut child, db) in started {
            let deadline = Instant::now() + Duration::from_secs(30);
            while child.try_wait().expect("try_wait").is_none() {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("scp-relay did not exit within 30 seconds");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let out = child.wait_with_output().expect("collect scp-relay output");
            let stderr = String::from_utf8_lossy(&out.stderr);
            if out.status.code() != Some(1) {
                failures.push(format!("{:?}: {stderr}", out.status));
            }
            assert!(
                stderr.contains("SCP_RELAY_METRICS_PORT"),
                "the relay failed before it read the metrics port: {stderr}"
            );
            assert!(db.exists(), "the blob store was not opened: {stderr}");
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {RUNS} runs did not exit 1; the first: {}",
        failures.len(),
        failures.first().map_or("", String::as_str)
    );
}
