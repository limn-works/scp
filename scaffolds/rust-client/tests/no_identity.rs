//! The built binary, run on a storage directory that holds no identity,
//! exits 1 and prints `SCP-IDENT-1100` with its reason (`03-identity.md`
//! §3.10.10).

use std::process::Command;

#[test]
fn a_run_without_a_stored_identity_exits_with_ident_1100() {
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("creating a temporary directory: {error}"),
    };
    let output = match Command::new(env!("CARGO_BIN_EXE_scp-rust-client"))
        .env("SCP_CLIENT_STORAGE_PATH", dir.path())
        .env("SCP_CLIENT_TRANSPORT_URL", "wss://example.invalid/scp/v1")
        .output()
    {
        Ok(output) => output,
        Err(error) => panic!("running the client: {error}"),
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains(
            "error: SCP-IDENT-1100: no substrate satisfies the independent-residence \
             requirement for next-set keys (security model 9.7.4.1 item 3a), so identity \
             creation fails closed. This storage directory holds no identity"
        ),
        "stderr: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}
