//! SCP-407 criterion 2 (b): no tree-key verifier takes a resolver or an
//! `IdentityBackend`, resolves a fragment, or reads a key-event log
//! (`09-security-model.md` §9.7.1, "Tree-key arm": "It resolves no fragment
//! and reads no key-event log").
//!
//! The check is positive, over the files of `context/tree_key/`:
//! - The file set is read from the directory. Its `.rs` files other than the
//!   test module `tests.rs` are exactly [`FILES`], and its only
//!   subdirectory is `tests`. In those files, every `mod` item is refused but
//!   `mod error;` and the `#[cfg(test)]` `mod tests;` of `mod.rs`, so no
//!   verifier code sits in an inline module or a new file.
//! - Every `use` path, at every nesting level, starts with an item of
//!   [`ITEMS`] or with `self`, `super` or `crate::context::tree_key`'s own
//!   `error` module.
//! - Every other path, one segment included (a body's, a signature's, a
//!   type's, and each word of two or more segments in a macro's tokens),
//!   starts with an item of [`ITEMS`], with a name the files define, bind
//!   or import through a checked `use`, or with a primitive or prelude name
//!   of [`PRELUDE`].
//! - It refuses every macro, every `static` and every `#[path]` attribute.
//!
//! The decision is by these allowed sets: [`ITEMS`] names no `KeyResolver`,
//! no `IdentityBackend`, no `scp_kel` item and no `scp_identity` item.
//!
//! What it does not read: method calls, which carry no path, attributes
//! other than `#[path]`, and the bodies of the items [`ITEMS`] names.

use std::collections::BTreeSet;
use std::path::Path;

use syn::visit::Visit;

use super::TestResult;

/// The module's directory.
const DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/context/tree_key");

/// The verifier files, the directory's `.rs` files but the test module.
const FILES: [&str; 2] = ["mod.rs", "error.rs"];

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
const PRELUDE: [&str; 26] = [
    "u8", "u16", "u32", "u64", "usize", "bool", "str", "String", "Vec", "Option", "Some", "None",
    "Result", "Ok", "Err", "Self", "self", "Default", "Iterator", "Box", "Fn", "FnOnce", "From",
    "Into", "Copy", "Clone",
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

/// The first pass: every name the file defines, binds or imports, at every
/// nesting level.
#[derive(Default)]
struct Names(BTreeSet<String>);

impl<'ast> Visit<'ast> for Names {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        let ident = match item {
            syn::Item::Struct(item) => Some(&item.ident),
            syn::Item::Enum(item) => Some(&item.ident),
            syn::Item::Fn(item) => Some(&item.sig.ident),
            syn::Item::Const(item) => Some(&item.ident),
            syn::Item::Type(item) => Some(&item.ident),
            syn::Item::Trait(item) => Some(&item.ident),
            _ => None,
        };
        if let Some(ident) = ident {
            self.0.insert(ident.to_string());
        }
        if let syn::Item::Use(item) = item {
            expand(&item.tree, &[], &mut Vec::new(), &mut self.0);
        }
        syn::visit::visit_item(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.0.insert(item.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, item);
    }

    fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
        self.0.insert(pat.ident.to_string());
        syn::visit::visit_pat_ident(self, pat);
    }

    fn visit_type_param(&mut self, param: &'ast syn::TypeParam) {
        self.0.insert(param.ident.to_string());
        syn::visit::visit_type_param(self, param);
    }
}

/// The second pass: every path and item the check refuses.
struct Check<'a> {
    /// The file's name, for the `mod` rule.
    file: &'a str,
    names: BTreeSet<String>,
    refused: Vec<String>,
}

impl Check<'_> {
    fn allowed(&self, path: &[String]) -> bool {
        path.first().is_none_or(|first| {
            self.names.contains(first)
                || PRELUDE.contains(&first.as_str())
                || ITEMS.iter().any(|root| rooted(path, root))
        })
    }

    fn check(&mut self, path: &[String]) {
        if !self.allowed(path) {
            self.refused.push(path.join("::"));
        }
    }
}

/// Whether `attrs` hold `#[cfg(test)]`.
fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

impl<'ast> Visit<'ast> for Check<'_> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if attr.path().is_ident("path") {
            self.refused.push("#[path]".to_owned());
        }
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let name = item.ident.to_string();
        let declared = item.content.is_none() && self.file == "mod.rs";
        let allowed = declared && (name == "error" || (name == "tests" && test_only(&item.attrs)));
        if !allowed {
            self.refused.push(format!("mod {name}"));
        }
        if name == "tests" && allowed {
            return;
        }
        syn::visit::visit_item_mod(self, item);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let mut paths = Vec::new();
        expand(&item.tree, &[], &mut paths, &mut BTreeSet::new());
        for path in paths {
            let own = path
                .first()
                .is_some_and(|first| first == "self" || first == "super" || first == "error");
            let allowed = own || ITEMS.iter().any(|root| rooted(&path, root));
            if !allowed {
                self.refused.push(format!("use {}", path.join("::")));
            }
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

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.refused.push(format!("static {}", item.ident));
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let name: Vec<String> = mac
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        self.refused.push(format!("macro {}", name.join("::")));
        let text = mac.tokens.to_string().replace(" :: ", "::");
        for word in text.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':')) {
            let segments: Vec<String> = word
                .trim_matches(':')
                .split("::")
                .filter(|segment| !segment.is_empty())
                .map(str::to_owned)
                .collect();
            if segments.len() >= 2 {
                self.check(&segments);
            }
        }
    }
}

/// Every refusal in the file `file` whose source is `source`.
fn refusals(file: &str, source: &str) -> TestResult<Vec<String>> {
    let parsed = syn::parse_file(source)?;
    let mut names = Names::default();
    names.visit_file(&parsed);
    let mut check = Check {
        file,
        names: names.0,
        refused: Vec::new(),
    };
    check.visit_file(&parsed);
    Ok(check.refused)
}

/// The source of `name` in the module's directory.
fn source(name: &str) -> TestResult<String> {
    Ok(std::fs::read_to_string(Path::new(DIRECTORY).join(name))?)
}

#[test]
fn tree_key_verifiers_read_no_resolver_or_key_event_log() -> TestResult {
    let mut files = BTreeSet::new();
    let mut directories = BTreeSet::new();
    for entry in std::fs::read_dir(DIRECTORY)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type()?.is_dir() {
            directories.insert(name);
        } else if Path::new(&name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
            && name != "tests.rs"
        {
            files.insert(name);
        }
    }
    assert_eq!(files, BTreeSet::from(FILES.map(str::to_owned)));
    assert_eq!(directories, BTreeSet::from(["tests".to_owned()]));
    for file in FILES {
        assert_eq!(
            refusals(file, &source(file)?)?,
            Vec::<String>::new(),
            "{file}"
        );
    }
    Ok(())
}

/// A copy of `verify_in_group` with a resolver parameter, named by its path,
/// through a `use`, or through a `use` or a path inside an inline module or
/// a function body, with an `IdentityBackend` parameter, or reading a
/// key-event log, each added to `mod.rs`, fails the check; so do a new
/// submodule, a one-segment path no file defines, a macro, a `static` and a
/// `#[path]`.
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
            format!(
                "mod inner {{ use crate::context::KeyResolver; {} }}",
                copy("key_resolver: &KeyResolver")
            ),
            "use crate::context::KeyResolver",
        ),
        ("mod inner { pub fn head() {} }".to_owned(), "mod inner"),
        ("mod resolve;".to_owned(), "mod resolve"),
        (
            "fn head() { use scp_kel::replay; let _ = replay; }".to_owned(),
            "use scp_kel::replay",
        ),
        (
            copy("backend: &dyn scp_identity::IdentityBackend"),
            "scp_identity::IdentityBackend",
        ),
        (copy("backend: &dyn IdentityBackend"), "IdentityBackend"),
        (
            "fn head() { let _ = scp_kel::replay; }".to_owned(),
            "scp_kel::replay",
        ),
        (
            "fn head() { let _ = vec![scp_kel::key_state_at]; }".to_owned(),
            "scp_kel::key_state_at",
        ),
        ("fn head() { let _ = vec![0]; }".to_owned(), "macro vec"),
        ("static RESOLVER: u8 = 0;".to_owned(), "static RESOLVER"),
        ("#[path = \"../x.rs\"] mod outside;".to_owned(), "#[path]"),
    ];
    for (added, refused) in cases {
        let found = refusals(FILES[0], &format!("{module}\n{added}\n"))?;
        assert!(
            found.iter().any(|item| item == refused),
            "{added}: {found:?}"
        );
    }
    Ok(())
}
