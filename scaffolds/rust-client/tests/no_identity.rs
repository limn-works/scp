//! The built binary exits 1 with `SCP-IDENT-1100`, because no build can create
//! an identity (`03-identity.md` §3.10.10).

use std::process::Command;

#[test]
fn a_run_exits_with_ident_1100() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = Command::new(env!("CARGO_BIN_EXE_scp-rust-client"))
        .env("SCP_CLIENT_STORAGE_PATH", dir.path())
        .env("SCP_CLIENT_TRANSPORT_URL", "wss://example.invalid/scp/v1")
        .env_remove("SCP_STORAGE_KEY")
        .output()
        .expect("run the client");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.starts_with("error: SCP-IDENT-1100:"),
        "stderr: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// `SCP_STORAGE_KEY` is read before `.key` (`scp_node::self_host::resolve_storage_key`):
/// a value that is not 64 hex characters stops the client at the storage step,
/// before the identity step, and no `.key` file is written.
#[test]
fn an_invalid_scp_storage_key_stops_the_client_before_the_identity_step() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = Command::new(env!("CARGO_BIN_EXE_scp-rust-client"))
        .env("SCP_CLIENT_STORAGE_PATH", dir.path())
        .env("SCP_STORAGE_KEY", "not a key")
        .output()
        .expect("run the client");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.starts_with("error: storage:"), "stderr: {stderr}");
    assert!(!dir.path().join(".key").exists());
}
