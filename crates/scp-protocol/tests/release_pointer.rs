//! The release gate (`09-security-model.md` §9.6.4) and its fixtures
//! (`scripts/fixtures/release-pointer/`), both under one judgement,
//! `check_release`.
//!
//! [`the_build_pointer_passes_the_release_gate`] is the gate: on every
//! build it asserts that this build's `NODE_LIST_POINTER` is absent or
//! accepted, and with [`RELEASE_GATE`] set, as
//! `scripts/check-release-pointer.sh` sets it in the release workflow, it
//! asserts that the pointer is present and accepted.
//!
//! Each fixture case directory holds a `pointer.json`, the pointer's
//! literal form or `null` for a build with no pointer, and an `expect` of
//! `accepted` or `refused`. The fixture test reads every case on every pull
//! request.
//!
//! [`one_pointer_constant_and_no_caller_supplied_pointer`] parses every
//! Rust source under `crates/` with `syn` and holds the pointer's single
//! source: `NODE_LIST_POINTER` is declared once, in `node/pointer.rs`, no
//! other constant or static holds a `ReleasePointer`, and no production
//! `pub` function or `pub` struct field outside the pointer domain
//! (`crates/scp-protocol/src/node/`) takes a pointer from its caller
//! (`03-identity.md` §3.10.10 "Construction", `09-security-model.md`
//! §9.6.4).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use scp_protocol::node::address::AddressRefusal;
use scp_protocol::node::governed_list::{NodeListPart, NodeListRuleError};
use scp_protocol::node::{
    NODE_LIST_POINTER, NodeListPointerError, ReleasePointer, ReleaseRefusal, check_release,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// A fixture's pointer: its three fields, or `None` for `null`.
type Fixture = Option<([u8; 32], Vec<String>, u64)>;

/// The environment variable `scripts/check-release-pointer.sh` sets: with
/// it present, the gate asserts that the build carries a pointer.
const RELEASE_GATE: &str = "SCP_RELEASE_POINTER_GATE";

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
    let bootstrap = |rule| {
        Err(ReleaseRefusal::Pointer(NodeListPointerError::Bootstrap(
            rule,
        )))
    };
    let local = |refusal| bootstrap(NodeListRuleError::LocalBootstrap { index: 0, refusal });
    BTreeMap::from([
        ("absent", Err(ReleaseRefusal::Absent)),
        (
            "host-name",
            bootstrap(NodeListRuleError::BootstrapHostName { index: 0 }),
        ),
        ("loopback", local(AddressRefusal::NotGloballyReachable)),
        ("private-v4", local(AddressRefusal::NotGloballyReachable)),
        (
            "nat64-loopback",
            local(AddressRefusal::NotGloballyReachable),
        ),
        (
            "sixteen-urls",
            bootstrap(NodeListRuleError::Count {
                part: NodeListPart::Bootstrap,
                count: 16,
                min: 1,
                max: 15,
            }),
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
        let got = check_release(literal.as_ref());
        assert_eq!(&got, verdict, "{case}");
    }
    Ok(())
}

/// The release gate on this build's `NODE_LIST_POINTER`: absent or
/// accepted on every build, since a literal the constructor refuses never
/// reads as absence; present and accepted where [`RELEASE_GATE`] is set,
/// since an SDK release carries a pointer (§9.6.4).
#[test]
fn the_build_pointer_passes_the_release_gate() -> TestResult {
    let verdict = check_release(NODE_LIST_POINTER.as_ref());
    match verdict {
        Ok(()) => Ok(()),
        Err(ReleaseRefusal::Absent) if std::env::var_os(RELEASE_GATE).is_none() => Ok(()),
        Err(refusal) => Err(format!("the release gate refuses this build: {refusal}").into()),
    }
}

// --- the pointer's single source ------------------------------------------

/// The types that carry a pointer.
const POINTER_TYPES: [&str; 3] = ["NodeListPointer", "NodeListPointerConfig", "ReleasePointer"];

/// The pointer domain, `scp-protocol`'s `node` module: its production
/// entries that take a pointer are exactly those [`DOMAIN_ENTRIES`] names.
const POINTER_DOMAIN: &str = "crates/scp-protocol/src/node/";

/// The production entries of the pointer domain that take a pointer from
/// their caller: the file, the function, and why it may. Outside this crate
/// a production build gets a `NodeListPointer` only from `release_pointer`,
/// because `NodeListPointer::new` and `with_any_address` compile only for
/// tests and the conversion of a literal is private to the crate; so a
/// function here that takes a `NodeListPointer` reads under the build's
/// pointer or a test's, never under one a production caller chose. A new
/// entry in the domain fails the scan until it is listed here with its
/// reason.
const DOMAIN_ENTRIES: [(&str, &str, &str); 4] = [
    (
        "crates/scp-protocol/src/node/accept/refresh.rs",
        "new",
        "`RefreshRun::new` runs a refresh under a held NodeListPointer, which a production \
         caller outside this crate has only from `release_pointer`",
    ),
    (
        "crates/scp-protocol/src/node/accept/persist.rs",
        "decode",
        "`NodeListState::decode` reads the state stored under a held NodeListPointer, which a \
         production caller outside this crate has only from `release_pointer`",
    ),
    (
        "crates/scp-protocol/src/node/pointer.rs",
        "check_release",
        "the release gate's verdict on a literal; it returns no pointer",
    ),
    (
        "crates/scp-protocol/src/node/pointer.rs",
        "release_pointer_of",
        "the bridges' verdict on a literal, which `release_pointer` makes of the constant; it \
         returns no pointer",
    ),
];

/// The one file that declares `NODE_LIST_POINTER`.
const POINTER_HOME: &str = "crates/scp-protocol/src/node/pointer.rs";

/// Every identifier a syntax node names.
#[derive(Default)]
struct Idents(Vec<String>);

impl<'ast> syn::visit::Visit<'ast> for Idents {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.0.push(ident.to_string());
    }
}

/// Whether `ty` names a pointer type.
fn names_pointer(ty: &syn::Type) -> bool {
    let mut idents = Idents::default();
    syn::visit::Visit::visit_type(&mut idents, ty);
    idents
        .0
        .iter()
        .any(|ident| POINTER_TYPES.contains(&ident.as_str()))
}

/// Whether `attrs` compile the item only for tests: a `cfg` that names
/// `test` or the `testing` feature and negates nothing.
fn test_gated(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let syn::Meta::List(list) = &attr.meta else {
            return false;
        };
        let tokens = list.tokens.to_string();
        list.path.is_ident("cfg")
            && !tokens.contains("not")
            && (tokens
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|word| word == "test")
                || tokens.contains("\"testing\""))
    })
}

/// Whether a `fn` signature takes a pointer from its caller.
fn takes_pointer(sig: &syn::Signature) -> bool {
    sig.inputs.iter().any(|input| match input {
        syn::FnArg::Typed(arg) => names_pointer(&arg.ty),
        syn::FnArg::Receiver(_) => false,
    })
}

/// What the scan found: where each `NODE_LIST_POINTER` and other pointer
/// constant is declared, each production entry that takes a pointer, and
/// each listed domain entry it found.
#[derive(Default)]
struct Scan {
    constants: Vec<String>,
    other_constants: Vec<String>,
    entries: Vec<String>,
    listed: Vec<(String, String)>,
}

impl Scan {
    /// Records the entry `name` of kind `kind` in `file`: a listed domain
    /// entry is kept apart, every other one fails the scan.
    fn entry(&mut self, file: &str, kind: &str, name: &syn::Ident) {
        let name = name.to_string();
        if DOMAIN_ENTRIES
            .iter()
            .any(|(home, listed, _)| *home == file && *listed == name)
        {
            self.listed.push((file.to_owned(), name));
        } else {
            self.entries.push(format!("{file}: {kind} {name}"));
        }
    }

    fn constant(&mut self, file: &str, name: &syn::Ident, ty: &syn::Type) {
        if name == "NODE_LIST_POINTER" {
            self.constants.push(file.to_owned());
        } else if names_pointer(ty) {
            self.other_constants.push(format!("{file}: {name}"));
        }
    }

    /// Scans `items` of `file`; `production` is false inside test-gated
    /// code, where only constants are counted.
    fn items(&mut self, file: &str, items: &[syn::Item], production: bool) {
        for item in items {
            match item {
                syn::Item::Const(item) => self.constant(file, &item.ident, &item.ty),
                syn::Item::Static(item) => self.constant(file, &item.ident, &item.ty),
                syn::Item::Fn(item) => {
                    if production
                        && !test_gated(&item.attrs)
                        && matches!(item.vis, syn::Visibility::Public(_))
                        && takes_pointer(&item.sig)
                    {
                        self.entry(file, "fn", &item.sig.ident);
                    }
                }
                syn::Item::Impl(block) => {
                    let gated = test_gated(&block.attrs);
                    let trait_impl = block.trait_.is_some();
                    for member in &block.items {
                        match member {
                            syn::ImplItem::Const(item) => {
                                self.constant(file, &item.ident, &item.ty);
                            }
                            syn::ImplItem::Fn(item) => {
                                let public =
                                    trait_impl || matches!(item.vis, syn::Visibility::Public(_));
                                if production
                                    && !gated
                                    && !test_gated(&item.attrs)
                                    && public
                                    && takes_pointer(&item.sig)
                                {
                                    self.entry(file, "method", &item.sig.ident);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                syn::Item::Trait(item) => {
                    for member in &item.items {
                        if let syn::TraitItem::Fn(method) = member
                            && production
                            && !test_gated(&item.attrs)
                            && !test_gated(&method.attrs)
                            && takes_pointer(&method.sig)
                        {
                            self.entry(file, "trait method", &method.sig.ident);
                        }
                    }
                }
                syn::Item::Struct(item) => {
                    let pointer_field = item.fields.iter().any(|field| {
                        matches!(field.vis, syn::Visibility::Public(_)) && names_pointer(&field.ty)
                    });
                    if production && !test_gated(&item.attrs) && pointer_field {
                        self.entry(file, "struct", &item.ident);
                    }
                }
                syn::Item::Enum(item) => {
                    // A variant's fields are as public as the enum.
                    let pointer_variant = item
                        .variants
                        .iter()
                        .any(|variant| variant.fields.iter().any(|field| names_pointer(&field.ty)));
                    if production
                        && !test_gated(&item.attrs)
                        && matches!(item.vis, syn::Visibility::Public(_))
                        && pointer_variant
                    {
                        self.entry(file, "enum", &item.ident);
                    }
                }
                syn::Item::Mod(module) => {
                    if let Some((_, inner)) = &module.content {
                        let inner_production = production && !test_gated(&module.attrs);
                        self.items(file, inner, inner_production);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Every `.rs` file under `dir`, recursively, in a fixed order.
fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) -> TestResult {
    let mut entries = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::path);
    for entry in entries {
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            if path.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            rust_files(&path, found)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
    Ok(())
}

/// Whether the file at `relative` is test code as a whole: under a
/// `tests`, `benches` or `examples` directory, or a `tests.rs` module.
fn test_file(relative: &str) -> bool {
    relative
        .split('/')
        .any(|part| matches!(part, "tests" | "benches" | "examples" | "tests.rs"))
}

/// The pointer has one source: `NODE_LIST_POINTER`, declared once in
/// `node/pointer.rs` and held by no other constant; no production `pub`
/// function, method, trait method, `pub` field or enum variant field takes
/// a pointer from its caller, but the domain entries [`DOMAIN_ENTRIES`]
/// lists, and each listed entry still exists.
///
/// Mutants: a second `pub const NODE_LIST_POINTER` in another crate; a
/// `pub fn new(storage, client, pointer: NodeListPointer)` outside
/// `#[cfg(test)]`; a `pub pointer: NodeListPointer` field on a production
/// config struct. Each one fails the scan.
#[test]
fn one_pointer_constant_and_no_caller_supplied_pointer() -> TestResult {
    let crates = workspace_root()?.join("crates");
    let mut files = Vec::new();
    rust_files(&crates, &mut files)?;
    assert!(files.len() > 100, "the scan read {} files", files.len());
    let mut scan = Scan::default();
    for path in &files {
        let relative = format!(
            "crates/{}",
            path.strip_prefix(&crates)?
                .to_string_lossy()
                .replace('\\', "/")
        );
        let parsed = syn::parse_file(&std::fs::read_to_string(path)?)
            .map_err(|error| format!("{relative}: {error}"))?;
        let production = !test_file(&relative) && !test_gated(&parsed.attrs);
        scan.items(&relative, &parsed.items, production);
    }
    assert_eq!(scan.constants, vec![POINTER_HOME.to_owned()]);
    assert!(
        scan.other_constants.is_empty(),
        "{:?}",
        scan.other_constants
    );
    assert!(scan.entries.is_empty(), "{:?}", scan.entries);
    let mut listed: Vec<(String, String)> = DOMAIN_ENTRIES
        .iter()
        .map(|(file, name, _)| ((*file).to_owned(), (*name).to_owned()))
        .collect();
    listed.sort();
    scan.listed.sort();
    scan.listed.dedup();
    assert_eq!(
        scan.listed, listed,
        "a listed domain entry no longer exists"
    );
    assert!(
        DOMAIN_ENTRIES
            .iter()
            .all(|(file, _, reason)| file.starts_with(POINTER_DOMAIN) && !reason.is_empty())
    );
    Ok(())
}

/// The scan's three judgements on sources written to fail them, and one
/// written to pass: the detector is fed a case that must fail.
#[test]
fn the_pointer_scan_refuses_each_mutant() -> TestResult {
    let mut scan = Scan::default();
    let mutants = syn::parse_file(
        "pub const NODE_LIST_POINTER: Option<ReleasePointer<'static>> = None;
         pub const SECOND: Option<ReleasePointer<'static>> = None;
         pub fn new(pointer: NodeListPointer) {}
         pub struct Config { pub pointer: Option<NodeListPointer> }
         impl Network { pub fn with(&self, config: NodeListPointerConfig) {} }
         pub trait Build { fn build(pointer: &NodeListPointer); }
         pub enum Source { Release, Custom(NodeListPointer) }",
    )?;
    scan.items("crates/x/src/lib.rs", &mutants.items, true);
    assert_eq!(scan.constants, vec!["crates/x/src/lib.rs".to_owned()]);
    assert_eq!(
        scan.other_constants,
        vec!["crates/x/src/lib.rs: SECOND".to_owned()]
    );
    assert_eq!(scan.entries.len(), 5, "{:?}", scan.entries);
    assert!(
        scan.entries
            .contains(&"crates/x/src/lib.rs: enum Source".to_owned())
    );

    // In the domain, a listed entry is kept apart and an unlisted one fails.
    let mut domain = Scan::default();
    let entries = syn::parse_file(
        "impl RefreshRun { pub fn new(pointer: &NodeListPointer, state: &State) -> Self { todo!() } }
         pub fn run_under(pointer: &NodeListPointer) {}",
    )?;
    domain.items(
        "crates/scp-protocol/src/node/accept/refresh.rs",
        &entries.items,
        true,
    );
    assert_eq!(
        domain.listed,
        vec![(
            "crates/scp-protocol/src/node/accept/refresh.rs".to_owned(),
            "new".to_owned()
        )]
    );
    assert_eq!(
        domain.entries,
        vec!["crates/scp-protocol/src/node/accept/refresh.rs: fn run_under".to_owned()]
    );

    let mut clean = Scan::default();
    let passing = syn::parse_file(
        "fn load(pointer: NodeListPointer) {}
         pub(crate) fn under(pointer: Option<NodeListPointer>) {}
         impl Reader { pub fn pointer(&self) -> &NodeListPointer { todo!() } }
         #[cfg(any(test, feature = \"testing\"))]
         pub fn with_pointer(pointer: NodeListPointer) {}
         #[cfg(test)]
         mod tests { pub fn fixture(pointer: NodeListPointer) {} }",
    )?;
    clean.items("crates/x/src/lib.rs", &passing.items, true);
    assert!(clean.entries.is_empty(), "{:?}", clean.entries);
    assert!(test_file("crates/x/src/network/tests.rs"));
    assert!(test_file("crates/x/tests/it.rs"));
    assert!(!test_file("crates/x/src/network/list.rs"));
    Ok(())
}
