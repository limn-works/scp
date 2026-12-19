//! A `scp-node` rejects `SCP_RELAY_STORAGE_BACKEND` values `postgres` and `s3`
//! that it cannot serve (a build without `cloud-blobs`, or a missing URL or
//! bucket) instead of opening another blob store. `--self-host`, which opens
//! only `SQLite`, and `--ephemeral`, which keeps blobs in memory, reject both in
//! every build that has the mode. A persistent full node and a `--relay-only`
//! node also reject an unset or empty backend, which has no default, and a
//! `sqlite` backend whose path is unset or relative. Both modes require
//! `SCP_RELAY_PUSH_PLATFORMS` (PUSH-012); a full node keeps its push store,
//! keyed and owner-only, in its storage directory, and refuses the relay-only
//! push store variables.

#![allow(clippy::expect_used, clippy::panic)]

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Returns the path to the compiled `scp-node` binary.
fn node_bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_scp-node"))
}

/// A command that runs `scp-node` with `SCP_RELAY_URL` set and
/// `SCP_RELAY_PUSH_PLATFORMS=none`. A `--relay-only` node refuses to start
/// without either, and a persistent full node without the push selection, so
/// each test reaches the configuration it tests.
fn node_command() -> Command {
    let mut command = Command::new(node_bin());
    command
        .env("SCP_RELAY_URL", "wss://relay.example/scp/v1")
        .env("SCP_RELAY_PUSH_PLATFORMS", "none");
    command
}

/// PUSH-012: a `--relay-only` node selects push as `scp-relay` does, so an
/// unset `SCP_RELAY_PUSH_PLATFORMS` makes it exit 1 naming the variable and
/// SCP-CAPSEL-8000 before it opens its blob store, and a push platform with no
/// push store makes it exit 1 too.
#[test]
fn relay_only_requires_a_push_selection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("must-not-exist.db");
    for (value, named) in [
        (None, "SCP_RELAY_PUSH_PLATFORMS is unset or empty"),
        (Some("apns"), "SCP_RELAY_PUSH_STORE"),
    ] {
        let mut command = node_command();
        command
            .arg("--relay-only")
            .current_dir(tmp.path())
            .env("SCP_RELAY_STORAGE_BACKEND", "sqlite")
            .env("SCP_RELAY_STORAGE_PATH", &db_path)
            .env("SCP_RELAY_BIND_ADDR", "127.0.0.1:0")
            .env_remove("SCP_RELAY_PUSH_STORE")
            .env_remove("RUST_LOG");
        match value {
            Some(v) => command.env("SCP_RELAY_PUSH_PLATFORMS", v),
            None => command.env_remove("SCP_RELAY_PUSH_PLATFORMS"),
        };
        let output = output_within_deadline(&mut command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{value:?}: {stderr}");
        assert!(stderr.contains(named), "{value:?}: {stderr}");
        if value.is_none() {
            assert!(stderr.contains("SCP-CAPSEL-8000"), "{stderr}");
        }
        assert!(!db_path.exists(), "{value:?} opened {}", db_path.display());
    }
}

/// PUSH-023: a `--relay-only` node serves no `.well-known/scp` document, so
/// it refuses `webpush` in `SCP_RELAY_PUSH_PLATFORMS`: it exits 1 naming the
/// variable and SCP-CAPSEL-8001 before it opens its blob store, though every
/// `WebPush` variable is set. Only a full node offers `WebPush`.
#[test]
fn relay_only_refuses_webpush() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("must-not-exist.db");
    for value in ["webpush", "apns,webpush"] {
        let mut command = node_command();
        command
            .arg("--relay-only")
            .current_dir(tmp.path())
            .env("SCP_RELAY_PUSH_PLATFORMS", value)
            .env("SCP_RELAY_PUSH_STORE", "sqlite")
            .env("SCP_RELAY_PUSH_STORE_PATH", tmp.path().join("push.db"))
            .env(
                "SCP_RELAY_WEBPUSH_VAPID_KEY_PATH",
                tmp.path().join("vapid.pem"),
            )
            .env(
                "SCP_RELAY_WEBPUSH_VAPID_SUBJECT",
                "mailto:operator@relay.example",
            )
            .env("SCP_RELAY_WEBPUSH_NAT64_PREFIXES", "none")
            .env("SCP_RELAY_STORAGE_BACKEND", "sqlite")
            .env("SCP_RELAY_STORAGE_PATH", &db_path)
            .env("SCP_RELAY_BIND_ADDR", "127.0.0.1:0")
            .env_remove("RUST_LOG");
        let output = output_within_deadline(&mut command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{value}: {stderr}");
        assert!(
            stderr.contains("SCP_RELAY_PUSH_PLATFORMS lists webpush"),
            "{value}: {stderr}"
        );
        assert!(stderr.contains("SCP-CAPSEL-8001"), "{value}: {stderr}");
        assert!(!db_path.exists(), "{value} opened {}", db_path.display());
    }
}

/// Runs `command` and returns its output, killing the child and failing the
/// test when it has not exited after 30 seconds.
///
/// The caller expects `scp-node` to reject its configuration and exit. A
/// regression that falls back to another store starts a node that serves
/// forever, and this deadline turns that hang into a failed assertion.
fn output_within_deadline(command: &mut Command) -> Output {
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn scp-node");
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().expect("try_wait").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("scp-node did not exit within 30 seconds, so it is serving a fallback store");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().expect("collect scp-node output")
}

/// A persistent full node and a `--relay-only` node each exit non-zero on
/// `postgres` without `SCP_RELAY_DATABASE_URL` and on `s3` without
/// `SCP_RELAY_S3_BUCKET`, in either case, and open no `SQLite` blob store in
/// their place. A build that compiled the arm names the missing variable; a
/// build without `cloud-blobs` names the feature, and the full node exits
/// before it creates its storage directory, its storage key, or its root and
/// custody stores.
///
/// `--relay-only` reads the backend in `scp-node`'s own `run_relay_only`, not
/// through `scp_transport::startup::start_relay_from_env`, so the `scp-relay`
/// binary's test does not cover that path.
///
/// Which of the two errors to expect is read from the `scp-transport` this test
/// links, and not from this package's own `cloud-blobs` feature: cargo unifies
/// `scp-transport`'s features across every package one invocation builds, so
/// `scp-relay`'s `cloud-blobs` alone compiles the arms into this binary too.
/// This package's own `cloud-blobs` feature decides one case: a build with it
/// on must list both arms, so the test fails when that feature stops enabling
/// `scp-transport/postgres-blob` or `scp-transport/s3-blob`.
#[test]
fn a_cloud_backend_fails_closed() {
    let compiled = scp_transport::startup::valid_backends();
    for backend in ["postgres", "s3"] {
        assert!(
            !cfg!(feature = "cloud-blobs") || compiled.split(", ").any(|name| name == backend),
            "scp-node's cloud-blobs feature is on, but this build lists only {compiled} and not '{backend}'"
        );
    }
    let cases = [
        ("postgres", "postgres", "SCP_RELAY_DATABASE_URL"),
        ("postgres", "POSTGRES", "SCP_RELAY_DATABASE_URL"),
        ("s3", "s3", "SCP_RELAY_S3_BUCKET"),
        ("s3", "S3", "SCP_RELAY_S3_BUCKET"),
    ];
    for mode in [&[][..], &["--relay-only"][..]] {
        for (backend, value, required_var) in cases {
            let tmp = tempfile::tempdir().expect("tempdir");
            let blob_db = tmp.path().join("blobs.db");
            let node_storage = tmp.path().join("node-storage");
            let output = output_within_deadline(
                node_command()
                    .args(mode)
                    .current_dir(tmp.path())
                    .env("SCP_NODE_DOMAIN", "example.com")
                    .env("SCP_NODE_BIND_ADDR", "127.0.0.1:0")
                    .env("SCP_RELAY_BIND_ADDR", "127.0.0.1:0")
                    .env("SCP_STORAGE_PATH", &node_storage)
                    .env("SCP_RELAY_STORAGE_PATH", &blob_db)
                    .env("SCP_RELAY_STORAGE_BACKEND", value)
                    .env_remove(required_var)
                    .env_remove("SCP_NODE_DHT_MODE")
                    .env_remove("SCP_STORAGE_KEY")
                    .env_remove("RUST_LOG"),
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            let case = format!("{value} {mode:?}");
            assert!(!output.status.success(), "{case}: {stderr}");
            if compiled.split(", ").any(|name| name == backend) {
                assert!(stderr.contains(required_var), "{case}: {stderr}");
            } else {
                assert!(
                    stderr.contains(&format!("'{backend}' is not compiled into this binary")),
                    "{case}: {stderr}"
                );
                assert!(
                    stderr.contains("--features cloud-blobs"),
                    "{case}: {stderr}"
                );
                assert!(
                    !node_storage.exists(),
                    "{case} created {} before rejecting the backend",
                    node_storage.display()
                );
            }
            assert!(!blob_db.exists(), "{case} opened {}", blob_db.display());
        }
    }
}

/// `--self-host` exits non-zero on `postgres` and `s3`, in either case, and
/// names the value, instead of serving from a `SQLite` store the operator did
/// not select. A build with the `testing` feature also runs `--ephemeral`, which
/// exits the same way instead of keeping blobs in memory.
#[test]
fn a_fixed_store_mode_rejects_a_cloud_backend() {
    let mut modes = vec![("--self-host", "in SQLite under its storage directory")];
    if cfg!(feature = "testing") {
        modes.push(("--ephemeral", "in memory"));
    }
    for (flag, store) in modes {
        for backend in ["postgres", "s3", "POSTGRES", "S3"] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let output = output_within_deadline(
                node_command()
                    .arg(flag)
                    .current_dir(tmp.path())
                    .env("SCP_NODE_DOMAIN", "example.com")
                    .env("SCP_NODE_BIND_ADDR", "127.0.0.1:0")
                    .env("SCP_STORAGE_PATH", tmp.path().join("node-storage"))
                    .env("SCP_RELAY_STORAGE_BACKEND", backend)
                    .env("SCP_NODE_DHT_MODE", "disabled")
                    .env("SCP_NODE_SELF_HOST_NO_NAT", "1")
                    .env("SCP_NODE_SELF_HOST_PORT", "0")
                    .env_remove("RUST_LOG"),
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{flag} {backend}: {stderr}");
            assert!(
                stderr.contains(&format!(
                    "{flag} stores blobs {store} and cannot use SCP_RELAY_STORAGE_BACKEND='{backend}'"
                )),
                "{flag} {backend}: {stderr}"
            );
        }
    }
}

/// A persistent full node and a `--relay-only` node each exit 1 when
/// `SCP_RELAY_STORAGE_BACKEND` is unset, empty, or whitespace, with an error
/// naming the variable and SCP-CAPSEL-8000 (persistence spec §17.17.1: the
/// backend selection has no default), and the full node exits before it
/// creates its storage directory.
#[test]
fn an_unset_or_empty_backend_fails_closed() {
    for mode in [&[][..], &["--relay-only"][..]] {
        for value in [None, Some(""), Some(" ")] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let blob_db = tmp.path().join("blobs.db");
            let node_storage = tmp.path().join("node-storage");
            let mut command = node_command();
            command
                .args(mode)
                .current_dir(tmp.path())
                .env("SCP_NODE_DOMAIN", "example.com")
                .env("SCP_NODE_BIND_ADDR", "127.0.0.1:0")
                .env("SCP_RELAY_BIND_ADDR", "127.0.0.1:0")
                .env("SCP_STORAGE_PATH", &node_storage)
                .env("SCP_RELAY_STORAGE_PATH", &blob_db)
                .env_remove("SCP_NODE_DHT_MODE")
                .env_remove("SCP_STORAGE_KEY")
                .env_remove("RUST_LOG");
            match value {
                Some(v) => command.env("SCP_RELAY_STORAGE_BACKEND", v),
                None => command.env_remove("SCP_RELAY_STORAGE_BACKEND"),
            };
            let output = output_within_deadline(&mut command);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let case = format!("{value:?} {mode:?}");
            assert_eq!(output.status.code(), Some(1), "{case}: {stderr}");
            assert!(
                stderr.contains("SCP_RELAY_STORAGE_BACKEND is unset or empty"),
                "{case}: {stderr}"
            );
            assert!(stderr.contains("SCP-CAPSEL-8000"), "{case}: {stderr}");
            assert!(
                !node_storage.exists(),
                "{case} created {}",
                node_storage.display()
            );
            assert!(!blob_db.exists(), "{case} opened {}", blob_db.display());
        }
    }
}

/// A persistent full node and a `--relay-only` node each exit 1 on
/// `SCP_RELAY_STORAGE_BACKEND=sqlite` with `SCP_RELAY_STORAGE_PATH` unset or
/// relative, naming the variable, and create nothing in the working directory;
/// the full node exits before it creates its storage directory.
#[test]
fn a_sqlite_backend_without_an_absolute_path_fails_closed() {
    for mode in [&[][..], &["--relay-only"][..]] {
        for (path, expected) in [
            (None, "requires SCP_RELAY_STORAGE_PATH"),
            (Some("scp-relay.db"), "is a relative path"),
        ] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let work = tmp.path().join("work");
            std::fs::create_dir(&work).expect("create work dir");
            let node_storage = tmp.path().join("node-storage");
            let mut command = node_command();
            command
                .args(mode)
                .current_dir(&work)
                .env("SCP_NODE_DOMAIN", "example.com")
                .env("SCP_NODE_BIND_ADDR", "127.0.0.1:0")
                .env("SCP_RELAY_BIND_ADDR", "127.0.0.1:0")
                .env("SCP_STORAGE_PATH", &node_storage)
                .env("SCP_RELAY_STORAGE_BACKEND", "sqlite")
                .env_remove("SCP_NODE_DHT_MODE")
                .env_remove("SCP_STORAGE_KEY")
                .env_remove("RUST_LOG");
            match path {
                Some(p) => command.env("SCP_RELAY_STORAGE_PATH", p),
                None => command.env_remove("SCP_RELAY_STORAGE_PATH"),
            };
            let output = output_within_deadline(&mut command);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let case = format!("{path:?} {mode:?}");
            assert_eq!(output.status.code(), Some(1), "{case}: {stderr}");
            assert!(stderr.contains(expected), "{case}: {stderr}");
            assert!(
                !node_storage.exists(),
                "{case} created {}",
                node_storage.display()
            );
            let created: Vec<_> = std::fs::read_dir(&work).expect("read work dir").collect();
            assert!(created.is_empty(), "{case} created {created:?}");
        }
    }
}

/// PUSH-012: a persistent full node selects push as `scp-relay` does. An unset
/// `SCP_RELAY_PUSH_PLATFORMS` exits 1 naming the variable and SCP-CAPSEL-8000,
/// and a listed platform with no credential exits 1 naming the missing
/// variable; both exit before the node creates its storage directory or opens
/// its blob store.
#[test]
fn full_node_requires_a_push_selection() {
    for (value, named) in [
        (None, "SCP_RELAY_PUSH_PLATFORMS is unset or empty"),
        (Some("apns"), "SCP_RELAY_APNS_KEY_PATH"),
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let blob_db = tmp.path().join("blobs.db");
        let node_storage = tmp.path().join("node-storage");
        let mut command = node_command();
        command
            .current_dir(tmp.path())
            .env("SCP_NODE_DOMAIN", "example.com")
            .env("SCP_NODE_BIND_ADDR", "127.0.0.1:0")
            .env("SCP_STORAGE_PATH", &node_storage)
            .env("SCP_RELAY_STORAGE_BACKEND", "sqlite")
            .env("SCP_RELAY_STORAGE_PATH", &blob_db)
            .env_remove("SCP_RELAY_APNS_KEY_PATH")
            .env_remove("SCP_NODE_DHT_MODE")
            .env_remove("SCP_STORAGE_KEY")
            .env_remove("RUST_LOG");
        match value {
            Some(v) => command.env("SCP_RELAY_PUSH_PLATFORMS", v),
            None => command.env_remove("SCP_RELAY_PUSH_PLATFORMS"),
        };
        let output = output_within_deadline(&mut command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{value:?}: {stderr}");
        assert!(stderr.contains(named), "{value:?}: {stderr}");
        if value.is_none() {
            assert!(stderr.contains("SCP-CAPSEL-8000"), "{stderr}");
        }
        assert!(
            !node_storage.exists(),
            "{value:?} created {}",
            node_storage.display()
        );
        assert!(!blob_db.exists(), "{value:?} opened {}", blob_db.display());
    }
}

/// PUSH-012: a persistent full node refuses `SCP_RELAY_PUSH_STORE` and
/// `SCP_RELAY_PUSH_STORE_PATH`, which only `--relay-only` reads, instead of
/// ignoring them: either one makes it exit 1 naming the variable and
/// SCP-CAPSEL-8001, before it opens its blob store.
#[test]
fn full_node_refuses_a_push_store_variable() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("must-not-exist.db");
    for (var, value) in [
        ("SCP_RELAY_PUSH_STORE", "sqlite"),
        (
            "SCP_RELAY_PUSH_STORE_PATH",
            "/var/lib/scp-relay/push.sqlite",
        ),
    ] {
        let mut command = node_command();
        command
            .current_dir(tmp.path())
            .env("SCP_NODE_DOMAIN", "example.com")
            .env("SCP_NODE_BIND_ADDR", "127.0.0.1:0")
            .env("SCP_STORAGE_PATH", tmp.path().join("node-storage"))
            .env("SCP_RELAY_STORAGE_BACKEND", "sqlite")
            .env("SCP_RELAY_STORAGE_PATH", &db_path)
            .env_remove("SCP_RELAY_PUSH_STORE")
            .env_remove("SCP_RELAY_PUSH_STORE_PATH")
            .env(var, value)
            .env_remove("SCP_NODE_DHT_MODE")
            .env_remove("SCP_STORAGE_KEY")
            .env_remove("RUST_LOG");
        let output = output_within_deadline(&mut command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{var}: {stderr}");
        assert!(stderr.contains(var), "{var}: {stderr}");
        assert!(stderr.contains("SCP-CAPSEL-8001"), "{var}: {stderr}");
        assert!(!db_path.exists(), "{var} opened {}", db_path.display());
    }
}

/// PUSH-012: a persistent full node with `SCP_RELAY_PUSH_PLATFORMS=apns` and
/// valid APNs credentials keeps its push registration store at `push.sqlite`
/// in its storage directory, with mode 0600 and keyed with the instance's
/// storage key, so the file does not start with the plaintext `SQLite`
/// header. Unix only: mode 0600 is a Unix permission, and on a platform without
/// Unix permission bits the relay refuses every push credential file, so the
/// node never opens the push store there.
#[cfg(unix)]
#[test]
fn full_node_keeps_its_push_store_in_its_storage_directory() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().expect("tempdir");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 key");
    let p8 = tmp.path().join("AuthKey.p8");
    std::fs::write(&p8, key.serialize_pem()).expect("write the .p8 key");
    std::fs::set_permissions(&p8, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    let node_storage = tmp.path().join("node-storage");
    let mut child = node_command()
        .current_dir(tmp.path())
        .env("SCP_NODE_DOMAIN", "example.com")
        .env("SCP_NODE_BIND_ADDR", "127.0.0.1:0")
        .env("SCP_STORAGE_PATH", &node_storage)
        .env("SCP_RELAY_STORAGE_BACKEND", "sqlite")
        .env("SCP_RELAY_STORAGE_PATH", tmp.path().join("blobs.db"))
        .env("SCP_RELAY_PUSH_PLATFORMS", "apns")
        .env_remove("SCP_RELAY_PUSH_STORE")
        .env_remove("SCP_RELAY_PUSH_STORE_PATH")
        .env("SCP_RELAY_APNS_KEY_PATH", &p8)
        .env("SCP_RELAY_APNS_KEY_ID", "ABC123DEFG")
        .env("SCP_RELAY_APNS_TEAM_ID", "DEF123GHIJ")
        .env("SCP_RELAY_APNS_TOPIC", "org.example.app")
        .env("SCP_RELAY_APNS_ENVIRONMENT", "sandbox")
        .env_remove("SCP_NODE_DHT_MODE")
        .env_remove("SCP_STORAGE_KEY")
        .env_remove("RUST_LOG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn scp-node");
    // The node opens the push store before it resolves its identity, so the
    // store exists whether the build then serves or exits; the test stops it.
    let push_store = node_storage.join("push.sqlite");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !push_store.exists()
        && child.try_wait().expect("try_wait").is_none()
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let output = child.wait_with_output().expect("collect scp-node output");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        push_store.exists(),
        "the full node did not open {}: {stderr}",
        push_store.display()
    );
    let mode = std::fs::metadata(&push_store)
        .expect("stat the push store")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "the push store has mode {mode:o}");
    let header = std::fs::read(&push_store).expect("read the push store");
    assert!(
        !header.starts_with(b"SQLite format 3\0"),
        "the full node's push store is a plaintext SQLite file: {stderr}"
    );
}
