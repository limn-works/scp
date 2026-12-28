//! RCTX-030: `scp-client` depends on no `scp-runtime*` crate and no
//! `scp-node` (ADR-071, "What not to build"; ADR-057's scope fence), and no
//! constructor outside the `testing` module builds a member-client port
//! from one of that module's test ports.

use std::path::Path;
use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The crate name a `cargo tree --prefix none` line starts with.
fn crate_name(line: &str) -> &str {
    line.split_whitespace().next().unwrap_or("")
}

/// `cargo tree -p scp-client -e normal,build --target all --prefix none`
/// over this workspace's lock file names no `scp-runtime*` crate and no
/// `scp-node`. The positive control is the tree naming `scp-mls`, which
/// `scp-client` depends on, so an empty or failed run cannot pass.
///
/// Mutant: `scp-client`'s manifest gains `scp-runtime-types` as a
/// dependency; the tree names it.
#[test]
fn scp_client_depends_on_no_runtime_crate_and_no_node() -> TestResult {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--manifest-path",
            manifest,
            "-p",
            "scp-client",
            "-e",
            "normal,build",
            "--target",
            "all",
            "--prefix",
            "none",
        ])
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "cargo tree failed: {stderr}");
    let tree = String::from_utf8_lossy(&output.stdout);
    assert!(
        tree.lines().any(|line| crate_name(line) == "scp-mls"),
        "the tree names no scp-mls:\n{tree}"
    );
    let fenced: Vec<&str> = tree
        .lines()
        .map(crate_name)
        .filter(|name| name.starts_with("scp-runtime") || *name == "scp-node")
        .collect();
    assert!(
        fenced.is_empty(),
        "scp-client depends on {fenced:?}:\n{tree}"
    );
    Ok(())
}

/// The member-client test ports `src/testing.rs` declares.
const MEMBER_TEST_PORTS: [&str; 4] = [
    "KeyMemberSigner",
    "FixedAnchor",
    "ResolvedStates",
    "CountingLink",
];

/// The names of the types `src/testing.rs` declares.
fn testing_types(testing: &str) -> Vec<String> {
    testing
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("pub struct "))
        .filter_map(|rest| {
            rest.split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .map(str::to_owned)
        })
        .filter(|name| !name.is_empty())
        .collect()
}

/// The test ports are declared in `src/testing.rs`, which `src/lib.rs`
/// gates behind `cfg(any(test, feature = "testing"))`, and no other
/// source file of the crate but a `tests.rs` names one, so no shipped constructor builds a
/// member-client port from a test port. The positive control is the
/// testing module declaring the four member-client test ports.
///
/// Mutant: `src/member.rs` builds a `FixedAnchor` as a default anchor;
/// this test names the file.
#[test]
fn no_shipped_source_names_a_test_port() -> TestResult {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let testing = std::fs::read_to_string(src.join("testing.rs"))?;
    let names = testing_types(&testing);
    for port in MEMBER_TEST_PORTS {
        assert!(
            names.iter().any(|name| name == port),
            "src/testing.rs declares no {port}: {names:?}"
        );
    }
    let lib = std::fs::read_to_string(src.join("lib.rs"))?;
    assert!(
        lib.contains("#[cfg(any(test, feature = \"testing\"))]\npub mod testing;"),
        "src/lib.rs does not gate the testing module"
    );
    let mut pending = vec![src.clone()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let shipped = path.extension().is_some_and(|ext| ext == "rs")
                && path != src.join("testing.rs")
                && path.file_name().is_some_and(|name| name != "tests.rs");
            if !shipped {
                continue;
            }
            let text = std::fs::read_to_string(&path)?;
            for name in MEMBER_TEST_PORTS {
                assert!(
                    !text.contains(name),
                    "{} names the test port {name}",
                    path.display()
                );
            }
        }
    }
    Ok(())
}
