#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! RCTX-006, the host assignment story: `05-contexts.md` §5.16.5 "Host
//! assignment" voids an assignment when an event after its `key_state_head`
//! drops its signing `#active` key or when a `RootRecovery` follows that head.
//! scp-kel's `ResolvedState::first_non_current_after` and
//! `ResolvedState::latest_root_recovery` answer those two questions, and
//! `scp_protocol::context::void_cause` is their one reader, so no other code
//! decides voidness from a partial reading of the rule.
//!
//! The gate parses every `.rs` file under `crates/` with `syn` and records
//! each method call, path and macro token that names either reader. It fails
//! on any record outside `void_cause`'s body in
//! `crates/scp-protocol/src/context/host_assignment.rs`, outside a scp-kel
//! module compiled only under exactly `#[cfg(test)]` (inline, or a file such a
//! declaration loads), and outside `crates/scp-kel/tests/`. The two readers'
//! own definitions are declarations, not callers. The gate first runs on a
//! seeded source with a second caller, which must fail.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::Visit;

/// The two readers `void_cause` alone calls.
const READERS: [&str; 2] = ["first_non_current_after", "latest_root_recovery"];

/// The file and top-level function allowed to call them.
const OWNER_FILE: &str = "crates/scp-protocol/src/context/host_assignment.rs";
const OWNER_FN: &str = "void_cause";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/scp-testing has a workspace root two levels up")
        .to_path_buf()
}

/// True for an attribute that is exactly `cfg(test)`.
fn is_cfg_test(attr: &syn::Attribute) -> bool {
    matches!(&attr.meta, syn::Meta::List(l) if l.path.is_ident("cfg") && l.tokens.to_string() == "test")
}

/// The `#[path = ".."]` of a module declaration.
fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| match &attr.meta {
        syn::Meta::NameValue(nv) if nv.path.is_ident("path") => match &nv.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) => Some(s.value()),
            _ => None,
        },
        _ => None,
    })
}

/// An out-of-line module declaration: its name and its `#[path]`.
type ModDecl = (String, Option<String>);

/// One reader mention: file, enclosing top-level function, and whether it
/// sits in a `#[cfg(test)]` module of its file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Mention {
    file: String,
    function: Option<String>,
    in_test_module: bool,
    name: String,
}

struct Scan<'a> {
    file: &'a str,
    function: Option<String>,
    test_depth: usize,
    mentions: Vec<Mention>,
    /// The out-of-line `mod x;` declarations under `#[cfg(test)]`, with
    /// their `#[path]`, so their files count as test modules.
    test_mod_decls: Vec<ModDecl>,
}

impl Scan<'_> {
    fn record(&mut self, name: &str) {
        if READERS.contains(&name) {
            self.mentions.push(Mention {
                file: self.file.to_owned(),
                function: self.function.clone(),
                in_test_module: self.test_depth > 0,
                name: name.to_owned(),
            });
        }
    }

    fn tokens(&mut self, tokens: TokenStream) {
        for tree in tokens {
            match tree {
                TokenTree::Ident(ident) => self.record(&ident.to_string()),
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let outer = self.function.clone();
        if outer.is_none() {
            self.function = Some(item.sig.ident.to_string());
        }
        syn::visit::visit_item_fn(self, item);
        self.function = outer;
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let test = item.attrs.iter().any(is_cfg_test);
        if item.content.is_none() && (test || self.test_depth > 0) {
            self.test_mod_decls
                .push((item.ident.to_string(), path_attr(&item.attrs)));
        }
        if test {
            self.test_depth += 1;
        }
        syn::visit::visit_item_mod(self, item);
        if test {
            self.test_depth -= 1;
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.record(&call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(last) = path.segments.last() {
            self.record(&last.ident.to_string());
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.tokens(mac.tokens.clone());
        syn::visit::visit_macro(self, mac);
    }
}

/// The files an out-of-line `mod name;` in `parent` loads.
fn child_files(parent: &Path, name: &str, path: Option<&str>) -> Vec<PathBuf> {
    let dir = parent.parent().expect("a source file has a directory");
    if let Some(path) = path {
        return vec![dir.join(path)];
    }
    let stem = parent.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let base = if matches!(stem, "mod" | "lib" | "main") {
        dir.to_path_buf()
    } else {
        dir.join(stem)
    };
    vec![
        base.join(format!("{name}.rs")),
        base.join(name).join("mod.rs"),
    ]
}

/// Every mention in `source` (labelled `file`), and the files its test-only
/// module declarations load.
fn scan(file: &str, source: &str) -> (Vec<Mention>, Vec<ModDecl>) {
    let parsed = syn::parse_file(source).unwrap_or_else(|e| panic!("{file}: {e}"));
    let file_test_only = parsed.attrs.iter().any(is_cfg_test);
    let mut scan = Scan {
        file,
        function: None,
        test_depth: usize::from(file_test_only),
        mentions: Vec::new(),
        test_mod_decls: Vec::new(),
    };
    scan.visit_file(&parsed);
    (scan.mentions, scan.test_mod_decls)
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every mention under `crates/`, with the scp-kel files that only a
/// `#[cfg(test)]` declaration loads marked as test modules.
fn mentions() -> Vec<Mention> {
    let mut files = Vec::new();
    rust_files(&workspace_root().join("crates"), &mut files);
    files.sort();
    let mut all = Vec::new();
    let mut test_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut pending: Vec<(PathBuf, Vec<ModDecl>)> = Vec::new();
    for path in &files {
        let rel = path
            .strip_prefix(workspace_root())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let (found, decls) = scan(&rel, &std::fs::read_to_string(path).unwrap());
        all.extend(found);
        pending.push((path.clone(), decls));
    }
    // A file a test-only declaration loads is test-only, and so is every file
    // its own declarations load: iterate to a fixed point.
    loop {
        let before = test_files.len();
        for (path, decls) in &pending {
            for (name, attr) in decls {
                test_files.extend(child_files(path, name, attr.as_deref()));
            }
            if test_files.contains(path) {
                let parsed = syn::parse_file(&std::fs::read_to_string(path).unwrap()).unwrap();
                for item in parsed.items {
                    if let syn::Item::Mod(m) = item
                        && m.content.is_none()
                    {
                        test_files.extend(child_files(
                            path,
                            &m.ident.to_string(),
                            path_attr(&m.attrs).as_deref(),
                        ));
                    }
                }
            }
        }
        if test_files.len() == before {
            break;
        }
    }
    let test_rel: BTreeSet<String> = test_files
        .iter()
        .filter_map(|p| p.strip_prefix(workspace_root()).ok())
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    for mention in &mut all {
        if test_rel.contains(&mention.file) {
            mention.in_test_module = true;
        }
    }
    all
}

/// The mentions the rule refuses.
fn violations(mentions: &[Mention]) -> Vec<&Mention> {
    mentions
        .iter()
        .filter(|m| {
            let owner = m.file == OWNER_FILE && m.function.as_deref() == Some(OWNER_FN);
            let kel_test = m.file.starts_with("crates/scp-kel/")
                && (m.in_test_module || m.file.starts_with("crates/scp-kel/tests/"));
            let definition = m.file == "crates/scp-kel/src/verdict.rs"
                && m.function.as_deref() == Some(m.name.as_str());
            !(owner || kel_test || definition)
        })
        .collect()
}

#[test]
fn seeded_second_caller_fails() {
    let source = r"
        pub fn void_cause(state: &S) -> Option<u64> { state.latest_root_recovery() }
        pub fn shortcut(state: &S) -> bool { state.first_non_current_after(&K, 0).is_some() }
        pub fn hidden(state: &S) -> bool { matches!(ResolvedState::latest_root_recovery(state), Some(_)) }
    ";
    let (found, _) = scan(OWNER_FILE, source);
    let refused: Vec<_> = violations(&found)
        .into_iter()
        .map(|m| m.function.clone())
        .collect();
    assert_eq!(
        refused,
        vec![Some("shortcut".to_owned()), Some("hidden".to_owned())]
    );
    let (elsewhere, _) = scan("crates/scp-protocol/src/other.rs", source);
    assert_eq!(violations(&elsewhere).len(), 3);
}

#[test]
fn void_cause_is_the_one_reader() {
    let found = mentions();
    assert!(
        found
            .iter()
            .any(|m| m.file == OWNER_FILE && m.function.as_deref() == Some(OWNER_FN)),
        "void_cause no longer calls the readers, so the scan is blind"
    );
    assert!(
        found
            .iter()
            .any(|m| m.file.starts_with("crates/scp-kel/src/") && m.in_test_module),
        "no scp-kel test module mention found, so test-module resolution is blind"
    );
    let refused = violations(&found);
    assert!(
        refused.is_empty(),
        "callers outside void_cause: {refused:#?}"
    );
}
