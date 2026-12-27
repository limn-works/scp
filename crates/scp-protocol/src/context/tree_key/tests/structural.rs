//! SCP-407 criterion 2 (b): no tree-key verifier takes a resolver or an
//! `IdentityBackend`, resolves a fragment, or reads a key-event log
//! (`09-security-model.md` §9.7.1, "Tree-key arm": "It resolves no fragment
//! and reads no key-event log").
//!
//! The check is positive, over each file of [`FILES`]: every `use` path, and
//! every path of two or more segments in a body, a signature or a macro's
//! tokens, starts with an item of [`ITEMS`], with a name the file defines or
//! imports through a checked `use`, or with a primitive or prelude name. The
//! list names no `KeyResolver`, no `IdentityBackend`, no `scp_kel` item and
//! no `scp_identity` item. A `#[path]` attribute and a `static` are refused.
//!
//! What it does not read: method calls, which carry no path, and the bodies
//! of the items [`ITEMS`] names.

use std::collections::BTreeSet;

use syn::visit::Visit;

use super::TestResult;

/// The verifier files, relative to the crate's `src`.
const FILES: [&str; 2] = ["context/tree_key/mod.rs", "context/tree_key/error.rs"];

/// The items a verifier file may name, each a whole-segment prefix of a path.
const ITEMS: [&str; 7] = [
    "std::collections::BTreeMap",
    "scp_crypto::p256::P256PublicKey",
    "scp_crypto::p256::verify_prehash_strict",
    "scp_did::Identifier",
    "scp_did::SigningKeyId",
    "crate::context::key_positions::AttestedKey",
    "crate::context::key_positions::LeafStanding",
];

/// Primitive and prelude names a path may start with.
const PRELUDE: [&str; 20] = [
    "u8", "u16", "u32", "u64", "usize", "bool", "str", "String", "Vec", "Option", "Some", "None",
    "Result", "Ok", "Err", "Self", "self", "Default", "Iterator", "Box",
];

/// Whether `path` starts with `root`, segment by segment.
fn rooted(path: &[String], root: &str) -> bool {
    let root: Vec<&str> = root.split("::").collect();
    path.len() >= root.len() && path.iter().zip(&root).all(|(a, b)| a == b)
}

/// The full paths of a `use` tree, and the names it brings into scope.
fn expand(
    tree: &syn::UseTree,
    prefix: &[String],
    paths: &mut Vec<Vec<String>>,
    names: &mut BTreeSet<String>,
) {
    let with = |ident: &syn::Ident| {
        let mut path = prefix.to_vec();
        path.push(ident.to_string());
        path
    };
    match tree {
        syn::UseTree::Path(next) => expand(&next.tree, &with(&next.ident), paths, names),
        syn::UseTree::Name(name) => {
            paths.push(with(&name.ident));
            names.insert(name.ident.to_string());
        }
        syn::UseTree::Rename(rename) => {
            paths.push(with(&rename.ident));
            names.insert(rename.rename.to_string());
        }
        syn::UseTree::Glob(_) => paths.push(prefix.to_vec()),
        syn::UseTree::Group(group) => {
            for tree in &group.items {
                expand(tree, prefix, paths, names);
            }
        }
    }
}

/// Every path and item the check refuses in one file.
struct Check {
    names: BTreeSet<String>,
    refused: Vec<String>,
}

impl Check {
    fn allowed(&self, path: &[String]) -> bool {
        path.first().is_none_or(|first| {
            self.names.contains(first)
                || PRELUDE.contains(&first.as_str())
                || ITEMS.iter().any(|root| rooted(path, root))
        })
    }

    fn check(&mut self, path: &[String]) {
        if path.len() >= 2 && !self.allowed(path) {
            self.refused.push(path.join("::"));
        }
    }
}

impl<'ast> Visit<'ast> for Check {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if attr.path().is_ident("path") {
            self.refused.push("#[path]".to_owned());
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        self.check(&segments);
        syn::visit::visit_path(self, path);
    }

    fn visit_item_use(&mut self, _: &'ast syn::ItemUse) {}

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.refused.push(format!("static {}", item.ident));
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        syn::visit::visit_macro(self, mac);
        let text = mac.tokens.to_string().replace(" :: ", "::");
        for word in text.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':')) {
            let segments: Vec<String> = word
                .trim_matches(':')
                .split("::")
                .filter(|segment| !segment.is_empty())
                .map(str::to_owned)
                .collect();
            self.check(&segments);
        }
    }
}

/// Every refusal in `source`.
fn refusals(source: &str) -> TestResult<Vec<String>> {
    let file = syn::parse_file(source)?;
    let mut names = BTreeSet::new();
    let mut uses = Vec::new();
    let mut modules = BTreeSet::new();
    for item in &file.items {
        let ident = match item {
            syn::Item::Use(item) => {
                expand(&item.tree, &[], &mut uses, &mut names);
                None
            }
            syn::Item::Mod(item) => {
                modules.insert(item.ident.to_string());
                Some(&item.ident)
            }
            syn::Item::Struct(item) => Some(&item.ident),
            syn::Item::Enum(item) => Some(&item.ident),
            syn::Item::Fn(item) => Some(&item.sig.ident),
            syn::Item::Const(item) => Some(&item.ident),
            syn::Item::Type(item) => Some(&item.ident),
            _ => None,
        };
        if let Some(ident) = ident {
            names.insert(ident.to_string());
        }
    }
    let mut check = Check {
        names: BTreeSet::new(),
        refused: Vec::new(),
    };
    for path in uses {
        let local = path.first().is_some_and(|first| modules.contains(first));
        if !local && !check.allowed(&path) {
            check.refused.push(format!("use {}", path.join("::")));
        }
    }
    check.names = names;
    check.visit_file(&file);
    Ok(check.refused)
}

/// The source of `file`, relative to the crate's `src`.
fn source(file: &str) -> TestResult<String> {
    Ok(std::fs::read_to_string(format!(
        "{}/src/{file}",
        env!("CARGO_MANIFEST_DIR")
    ))?)
}

#[test]
fn tree_key_verifiers_read_no_resolver_or_key_event_log() -> TestResult {
    for file in FILES {
        assert_eq!(refusals(&source(file)?)?, Vec::<String>::new(), "{file}");
    }
    Ok(())
}

/// A copy of `verify_in_group` with a resolver parameter, named by its path
/// or through a `use`, with an `IdentityBackend` parameter, or reading a
/// key-event log, each added to `mod.rs`, fails the check.
#[test]
fn a_verifier_with_a_resolver_parameter_fails_the_check() -> TestResult {
    let module = source(FILES[0])?;
    let copy = |parameter: &str| {
        format!(
            "pub fn verify_in_group_copy(maps: &LeafMaps, at: HeldRef, {parameter}) \
             -> Result<(), TreeKeyError> {{ maps.lookup(at).map(|_| ()).ok_or(TreeKeyError::SignatureInvalid) }}"
        )
    };
    let cases = [
        (
            copy("key_resolver: &crate::context::governance::KeyResolver"),
            "crate::context::governance::KeyResolver",
        ),
        (
            format!(
                "use crate::context::KeyResolver;\n{}",
                copy("key_resolver: &KeyResolver")
            ),
            "use crate::context::KeyResolver",
        ),
        (
            copy("backend: &dyn scp_identity::IdentityBackend"),
            "scp_identity::IdentityBackend",
        ),
        (
            "fn head() { let _ = scp_kel::replay; }".to_owned(),
            "scp_kel::replay",
        ),
        (
            "fn head() { let _ = vec![scp_kel::key_state_at]; }".to_owned(),
            "scp_kel::key_state_at",
        ),
        ("static RESOLVER: u8 = 0;".to_owned(), "static RESOLVER"),
        ("#[path = \"../x.rs\"] mod outside;".to_owned(), "#[path]"),
    ];
    for (added, refused) in cases {
        let found = refusals(&format!("{module}\n{added}\n"))?;
        assert!(
            found.iter().any(|item| item == refused),
            "{added}: {found:?}"
        );
    }
    Ok(())
}
