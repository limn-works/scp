//! Story SCP-368, the criterion that reads "The node-list acceptance logic
//! this story builds compiles for `wasm32-unknown-unknown`, takes every node
//! query through a port ...": node-list acceptance lives in `scp-protocol`
//! (`node/accept.rs`) behind a port, so the browser client runs it, and
//! `scp-protocol`'s `wasm32-unknown-unknown` dependency tree holds no
//! `tokio` "full" feature and no `mio` (ADR-057, the in-browser client).

use std::process::Command;

/// `cargo tree -p scp-protocol --target wasm32-unknown-unknown -e features`
/// over this workspace's lock file refuses `tokio`'s "full" feature and
/// `mio`. The positive control is the tree naming `scp-kel`, which
/// `scp-protocol` depends on, so an empty or failed run cannot pass.
#[test]
fn wasm_tree_has_no_tokio_full_or_mio() -> Result<(), std::io::Error> {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--manifest-path",
            manifest,
            "-p",
            "scp-protocol",
            "--target",
            "wasm32-unknown-unknown",
            "-e",
            "features",
        ])
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "cargo tree failed: {stderr}");
    let tree = String::from_utf8_lossy(&output.stdout);
    assert!(
        tree.contains("scp-kel v"),
        "the tree names no scp-kel:\n{tree}"
    );
    assert!(
        !tree.contains("tokio feature \"full\""),
        "the wasm32 tree enables tokio's \"full\" feature:\n{tree}"
    );
    assert!(
        !tree.lines().any(|line| line.contains("mio v")),
        "the wasm32 tree holds mio:\n{tree}"
    );
    Ok(())
}
