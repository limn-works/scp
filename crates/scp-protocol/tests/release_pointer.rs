//! The release gate's fixtures (`scripts/fixtures/release-pointer/`) under
//! the judgement the gate's binary runs, `check_release`
//! (`09-security-model.md` §9.6.4).
//!
//! Each case directory holds a `pointer.json`, the pointer's literal form
//! or `null` for a build with no pointer, and an `expect` of `accepted` or
//! `refused`. This test reads every case on every pull request, so a
//! fixture the gate would misjudge fails here before the gate's own
//! self-test runs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use scp_protocol::node::address::AddressRefusal;
use scp_protocol::node::{NodeListPointerError, ReleasePointer, ReleaseRefusal, check_release};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// A fixture's pointer: its three fields, or `None` for `null`.
type Fixture = Option<([u8; 32], Vec<String>, u64)>;

/// The fixture directory, relative to the repository root.
const FIXTURES: &str = "scripts/fixtures/release-pointer";

fn workspace_root() -> Result<PathBuf, String> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .ok_or("scp-protocol sits at crates/scp-protocol")?
        .to_path_buf())
}

/// The pointer a fixture writes: `None` for `null`, else its three fields.
fn read_pointer(path: &Path) -> TestResult<Fixture> {
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    if value.is_null() {
        return Ok(None);
    }
    let hex_hash = value["genesis_hash"]
        .as_str()
        .ok_or("genesis_hash is no string")?;
    let genesis_hash: [u8; 32] = hex::decode(hex_hash)?
        .try_into()
        .map_err(|_| "genesis_hash is not 32 bytes")?;
    let bootstrap = value["bootstrap"]
        .as_array()
        .ok_or("bootstrap is no array")?
        .iter()
        .map(|url| {
            url.as_str()
                .map(str::to_owned)
                .ok_or("a bootstrap URL is no string")
        })
        .collect::<Result<Vec<String>, _>>()?;
    let min_list_sequence = value["min_list_sequence"]
        .as_u64()
        .ok_or("min_list_sequence is no integer")?;
    Ok(Some((genesis_hash, bootstrap, min_list_sequence)))
}

/// What the judgement must give each case. The expectation comes from the
/// rule each case breaks (§9.6.3 "The record", §9.6.4), not from the code.
fn expected() -> BTreeMap<&'static str, Result<(), ReleaseRefusal>> {
    let local = |refusal| {
        Err(ReleaseRefusal::Pointer(
            NodeListPointerError::LocalAddress { index: 0, refusal },
        ))
    };
    BTreeMap::from([
        ("absent", Err(ReleaseRefusal::Absent)),
        (
            "host-name",
            Err(ReleaseRefusal::Pointer(NodeListPointerError::HostName {
                index: 0,
            })),
        ),
        ("loopback", local(AddressRefusal::NotGloballyReachable)),
        ("private-v4", local(AddressRefusal::NotGloballyReachable)),
        (
            "nat64-loopback",
            local(AddressRefusal::NotGloballyReachable),
        ),
        (
            "sixteen-urls",
            Err(ReleaseRefusal::Pointer(
                NodeListPointerError::TooManyBootstrap { count: 16 },
            )),
        ),
        ("valid", Ok(())),
    ])
}

/// Every fixture directory is a case this test names, each `expect` file
/// agrees with the case's expectation, and `check_release` gives each
/// case exactly that verdict. A deleted, added or renamed fixture fails the
/// first assertion.
#[test]
fn every_fixture_gets_the_verdict_its_rule_gives() -> TestResult {
    let expected = expected();
    let fixtures = workspace_root()?.join(FIXTURES);
    let mut cases: Vec<String> = std::fs::read_dir(&fixtures)?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;
    cases.sort();
    let named: Vec<&str> = expected.keys().copied().collect();
    assert_eq!(cases, named);
    for (case, verdict) in &expected {
        let dir = fixtures.join(case);
        let expect = std::fs::read_to_string(dir.join("expect"))?;
        let word = if verdict.is_ok() {
            "accepted"
        } else {
            "refused"
        };
        assert_eq!(expect.trim(), word, "{case}: expect file");
        let read = read_pointer(&dir.join("pointer.json"))?;
        let urls: Vec<&str> = read
            .as_ref()
            .map(|(_, urls, _)| urls.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let literal = read
            .as_ref()
            .map(|(genesis_hash, _, min_list_sequence)| ReleasePointer {
                genesis_hash: *genesis_hash,
                bootstrap: &urls,
                min_list_sequence: *min_list_sequence,
            });
        let got = check_release(literal.as_ref()).map(|_| ());
        assert_eq!(&got, verdict, "{case}");
    }
    Ok(())
}
