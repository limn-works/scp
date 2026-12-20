//! The built binary exits 1 with `SCP-IDENT-1100`, because no build can create
//! the operator identity (`03-identity.md` §3.10.10), and runs no protocol
//! step.

use std::process::Command;

#[test]
fn a_run_exits_with_ident_1100() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = Command::new(env!("CARGO_BIN_EXE_scp-cross-context-bridge"))
        .env_remove("SCP_STORAGE_KEY")
        .env_remove("SCP_BRIDGE_TRANSPORT_URL")
        .env("SCP_BRIDGE_STORAGE_PATH", dir.path().join("bridge"))
        .output()
        .expect("run the bridge");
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
