//! The release gate's judgement (`09-security-model.md` §9.6.4): an SDK
//! release carries a `NODE_LIST_POINTER`, and its literal passes the
//! pointer's constructor.
//!
//! With no argument it judges the constant this build compiled. With
//! `--pointer <file>` it judges a fixture: a JSON `null`, a build with no
//! pointer, or `{genesis_hash, bootstrap, min_list_sequence}` with the hash
//! in hex. It prints `accepted` or `refused: <reason>` and exits 0 or 1;
//! exit 2 is a usage or fixture fault. `scripts/check-release-pointer.sh`
//! runs it.

use std::process::ExitCode;

use scp_protocol::node::{NODE_LIST_POINTER, ReleasePointer, ReleaseRefusal, check_release};

/// A fixture's pointer: its fields, or `None` for `null`.
type Fixture = Option<([u8; 32], Vec<String>, u64)>;

/// Reads the fixture at `path`.
fn read_fixture(path: &str) -> Result<Fixture, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|error| format!("{path}: {error}"))?;
    if value.is_null() {
        return Ok(None);
    }
    let genesis_hash: [u8; 32] = value["genesis_hash"]
        .as_str()
        .and_then(|text| hex::decode(text).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("{path}: genesis_hash is not 32 bytes of hex"))?;
    let bootstrap = value["bootstrap"]
        .as_array()
        .ok_or_else(|| format!("{path}: bootstrap is no array"))?
        .iter()
        .map(|url| {
            url.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{path}: a bootstrap URL is no string"))
        })
        .collect::<Result<Vec<String>, String>>()?;
    let min_list_sequence = value["min_list_sequence"]
        .as_u64()
        .ok_or_else(|| format!("{path}: min_list_sequence is no unsigned integer"))?;
    Ok(Some((genesis_hash, bootstrap, min_list_sequence)))
}

/// The verdict on `fixture`.
fn judge(fixture: &Fixture) -> Result<(), ReleaseRefusal> {
    let urls: Vec<&str> = fixture
        .as_ref()
        .map(|(_, urls, _)| urls.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let literal = fixture
        .as_ref()
        .map(|(genesis_hash, _, min_list_sequence)| ReleasePointer {
            genesis_hash: *genesis_hash,
            bootstrap: &urls,
            min_list_sequence: *min_list_sequence,
        });
    check_release(literal.as_ref()).map(|_| ())
}

/// Writes `line` to `out`; a closed stream changes no verdict.
fn say(mut out: impl std::io::Write, line: &str) {
    if writeln!(out, "{line}").is_err() {
        // The exit status carries the verdict.
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let verdict = match args.as_slice() {
        [] => check_release(NODE_LIST_POINTER.as_ref()).map(|_| ()),
        [flag, path] if flag == "--pointer" => match read_fixture(path) {
            Ok(fixture) => judge(&fixture),
            Err(fault) => {
                say(std::io::stderr(), &fault);
                return ExitCode::from(2);
            }
        },
        _ => {
            say(
                std::io::stderr(),
                "usage: release_pointer_gate [--pointer <file>]",
            );
            return ExitCode::from(2);
        }
    };
    match verdict {
        Ok(()) => {
            say(std::io::stdout(), "accepted");
            ExitCode::SUCCESS
        }
        Err(refusal) => {
            say(std::io::stdout(), &format!("refused: {refusal}"));
            ExitCode::FAILURE
        }
    }
}
