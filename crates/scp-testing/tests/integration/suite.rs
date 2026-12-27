//! The integration tests of this crate, in one test program.
//!
//! Each file under `tests/` that Cargo builds as its own test program links the whole
//! dependency graph once more, so a change to this crate relinked 58 programs. Nextest
//! still runs every test in its own process, and a test's name starts with its file's name.
//!
//! The manifest sets `autotests = false`, so Cargo does not find a new file by itself.
//! Add it here as a module, or to the manifest as a `[[test]]` of its own;
//! `every_test_file_is_compiled` fails until one of the two names it.

mod adversarial_node;
mod agent_binding;
mod attacks;
mod broadcast;
mod capabilities;
mod compromise_recovery;
#[path = "../conformance_attestation.rs"]
mod conformance_attestation;
#[path = "../conformance_key_custody.rs"]
mod conformance_key_custody;
#[path = "../conformance_push.rs"]
mod conformance_push;
#[path = "../conformance_storage.rs"]
mod conformance_storage;
mod content_access;
mod context_lifecycle;
mod discovery;
mod economics;
mod encrypted_relay_roundtrip;
mod encryption;
mod fullstack;
mod governance;
#[path = "../governance_outcome_parity.rs"]
mod governance_outcome_parity;
mod harness_meta;
mod headless_next_set_conformance;
mod heartbeat_suppression;
mod identity;
mod identity_resolve;
mod key_state_params;
mod multi_relay;
mod network_simulation;
mod node;
mod node_reader;
mod outlet_caveats_binding_conformance;
mod outlet_economy_wiring;
mod outlet_error_conformance;
mod outlet_stream_conformance;
mod outlet_stream_vectors_common;
mod outlet_stream_vectors_through_open_path;
mod outlet_streaming_saga_conformance;
#[path = "../phase5_integration.rs"]
mod phase5_integration;
mod protocol_repository;
mod pseudonym_membership_rotation;
mod push_wake;
mod reconnect_sync;
mod saga_bridge_bootstrap;
mod sdk_usability;
mod sdk_wrapper;
#[path = "../subsume_caller_allowlist.rs"]
mod subsume_caller_allowlist;
mod test_double_gating;
mod transport;
mod tree_install;
mod welcome_delivery;

/// Cargo compiles a test file only if this file or the manifest names it.
#[test]
#[allow(clippy::expect_used)]
fn every_test_file_is_compiled() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("read the manifest");
    let suite = include_str!("suite.rs");
    let mut missing = Vec::new();
    for directory in ["tests", "tests/integration"] {
        for entry in std::fs::read_dir(root.join(directory)).expect("read the test directory") {
            let path = entry.expect("read a directory entry").path();
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .expect("a UTF-8 file name");
            let module = format!("mod {stem};");
            let target = format!(
                "path = \"{}\"",
                path.strip_prefix(root)
                    .expect("a path under the crate")
                    .display()
            );
            if stem != "suite"
                && !suite.lines().any(|line| line == module)
                && !manifest.lines().any(|line| line == target)
            {
                missing.push(path);
            }
        }
    }
    assert!(missing.is_empty(), "no test program compiles {missing:?}");
}
