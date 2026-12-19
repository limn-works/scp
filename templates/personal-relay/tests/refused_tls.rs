//! Runs the built relay binary with a TLS setting it must refuse, and checks
//! that it exits 1 before it creates its storage directory.

use std::path::Path;
use std::process::Command;

/// Every environment variable `config.rs` reads, removed so the host's
/// environment cannot change the outcome.
const RELAY_ENV: [&str; 11] = [
    "SCP_RELAY_DOMAIN",
    "SCP_RELAY_ACME_EMAIL",
    "SCP_RELAY_BIND_ADDR",
    "SCP_RELAY_TLS_SELF_SIGNED",
    "SCP_RELAY_TLS_CERT",
    "SCP_RELAY_TLS_KEY",
    "SCP_RELAY_STORAGE_PATH",
    "SCP_RELAY_STORAGE_KEY",
    "SCP_RELAY_DHT_GATEWAYS",
    "SCP_RELAY_LOG_LEVEL",
    "SCP_RELAY_LOG_FORMAT",
];

fn relay(storage: &Path, settings: &[(&str, &str)]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scp-personal-relay"));
    for name in RELAY_ENV {
        command.env_remove(name);
    }
    command
        .env_remove("RUST_LOG")
        .env("SCP_RELAY_STORAGE_PATH", storage)
        .env("SCP_RELAY_BIND_ADDR", "127.0.0.1:0")
        .envs(settings.iter().copied());
    command.output().expect("run scp-personal-relay")
}

fn assert_refused_before_storage(settings: &[(&str, &str)]) {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = dir.path().join("relay-data");
    let output = relay(&storage, settings);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{settings:?}: stdout {} stderr {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !storage.exists(),
        "{settings:?}: the relay created {} before refusing",
        storage.display()
    );
}

#[test]
fn self_signed_without_a_domain_exits_before_storage() {
    assert_refused_before_storage(&[("SCP_RELAY_TLS_SELF_SIGNED", "1")]);
}

#[test]
fn a_missing_manual_certificate_exits_before_storage() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing.pem");
    let missing = missing.to_str().expect("utf-8 path");
    assert_refused_before_storage(&[
        ("SCP_RELAY_DOMAIN", "relay.example.com"),
        ("SCP_RELAY_TLS_CERT", missing),
        ("SCP_RELAY_TLS_KEY", missing),
    ]);
}
