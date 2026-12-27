//! The integration tests of `scp-runtime`, in one test program.
//!
//! Each file under `tests/` that Cargo builds as its own test program links the whole
//! dependency graph once more, so a change to this crate relinked 41 programs. Nextest
//! still runs every test in its own process, and a test's name starts with its file's name.
//!
//! The manifest sets `autotests = false`, so Cargo does not find a new file by itself.
//! Add it here as a module, or to the manifest as a `[[test]]` of its own;
//! `every_test_file_is_compiled` fails until one of the two names it.

mod actor_saga_concurrent;
mod actor_saga_coordinator;
mod actor_saga_crash_recovery;
mod actor_state_shape;
mod actor_state_tests;
mod actor_tests;
mod agent_binding_integration;
mod cancel_safety;
mod class_s_tests;
mod content_access_governance_integration;
mod content_access_integration;
mod context_config_create;
mod context_host_misuse;
mod economy_integration;
mod envelope_validation_integration;
mod event_channel_producer;
mod event_log_leaves;
mod eventlog_convergence;
mod forward_compatibility_conformance;
mod identity_recovery_tests;
mod mls_provider_tests;
mod openmls_shared_storage_validation;
mod outlet_invoke_tests;
mod participation_event_log;
mod participation_record_supervisor;
mod persistence_ordering;
mod phase2_integration;
mod pseudonym_routing_integration;
mod push_tests;
mod running_context_domain;
mod shuttle_actor;
mod stream_counter_adapter_tests;
mod supervisor_floors_tests;
mod supervisor_handle_tests;
mod supervisor_open_outlet_stream_tests;
mod supervisor_streaming_saga_tests;
mod test_vectors;
mod ucan_validate_integration;

/// Cargo compiles a test file only if this file or the manifest names it.
#[test]
#[allow(clippy::expect_used)]
fn every_test_file_is_compiled() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("read the manifest");
    let suite = include_str!("suite.rs");
    let mut missing = Vec::new();
    for directory in ["tests"] {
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
            let target = format!("name = \"{stem}\"");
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
