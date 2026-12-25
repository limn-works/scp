//! AC1 test 20: the key-position verifier reads nothing outside the Commit
//! and the receiver's state (§9.7.1;
//! `07-trust-validation-and-capabilities.md` §7.3.1.1 "Receiver processing":
//! "No step reads a relay, a resolver, or a member's own key-event-log
//! view").
//!
//! The check is positive. Over every non-test source file of
//! `context/key_positions/`, every `use` path, and every path of two or more
//! segments anywhere in the file (macro bodies included), must be rooted in
//! the closed list below, or in a name the file itself defines or imports
//! through a checked `use`, or in a primitive or prelude name. The check also
//! refuses every `static` item and every `thread_local!`. A clock, a
//! resolver, a transport or a global therefore cannot enter the verifier
//! without a change to this list.

use std::collections::BTreeSet;

use syn::visit::Visit;

use super::TestResult;

/// The module's non-test source files.
const SOURCES: [(&str, &str); 8] = [
    ("advance.rs", include_str!("../advance.rs")),
    ("apply.rs", include_str!("../apply.rs")),
    ("classes.rs", include_str!("../classes.rs")),
    ("error.rs", include_str!("../error.rs")),
    ("merge.rs", include_str!("../merge.rs")),
    ("mod.rs", include_str!("../mod.rs")),
    ("position.rs", include_str!("../position.rs")),
    ("tree.rs", include_str!("../tree.rs")),
];

/// The roots a path may start with, each a whole-segment prefix.
const ROOTS: [&str; 18] = [
    "self",
    "Self",
    "super",
    // The governance state that decides the committer's grant, and the
    // decoded block the class check reads.
    "crate::context::governance::state",
    "crate::context::governance::wire",
    // The leaf classification the merge reads.
    "crate::context::leaf_owner",
    // `Capability::MemberInvite`.
    "crate::context::roles",
    // `SafeInteger`, the 2^53 − 1 bound.
    "crate::jcs",
    // The §9.10.12 frame decoder.
    "crate::node::key_events",
    "scp_did",
    "scp_event_log",
    // The chain and rank items: `ValidatedChain`, `resolve_set`,
    // `validate_entry` and their types.
    "scp_kel",
    "std::collections",
    "std::sync::Arc",
    "serde_json",
    "sha2",
    "thiserror",
    // The lowercase hex of each digest in the hashed element
    // (`05-contexts.md` §5.13.3).
    "hex",
];

/// Primitive and prelude names a path may start with.
const PRELUDE: [&str; 26] = [
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "isize", "bool", "char",
    "str", "String", "Vec", "Option", "Some", "None", "Result", "Ok", "Err", "Box", "Default",
    "ToString", "Iterator",
];

/// Whether `path` starts with `root`, segment by segment.
fn rooted(path: &[String], root: &str) -> bool {
    let root: Vec<&str> = root.split("::").collect();
    path.len() >= root.len()
        && path
            .iter()
            .zip(&root)
            .all(|(segment, root)| segment == root)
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
            if name.ident == "self" {
                paths.push(prefix.to_vec());
                if let Some(last) = prefix.last() {
                    names.insert(last.clone());
                }
            } else {
                paths.push(with(&name.ident));
                names.insert(name.ident.to_string());
            }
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

/// The names a file defines at its top level and the paths and names of its
/// `use` items.
fn scope(file: &syn::File) -> (BTreeSet<String>, Vec<Vec<String>>) {
    let mut names = BTreeSet::new();
    let mut uses = Vec::new();
    for item in &file.items {
        let ident = match item {
            syn::Item::Use(item) => {
                expand(&item.tree, &[], &mut uses, &mut names);
                None
            }
            syn::Item::Struct(item) => Some(&item.ident),
            syn::Item::Enum(item) => Some(&item.ident),
            syn::Item::Fn(item) => Some(&item.sig.ident),
            syn::Item::Const(item) => Some(&item.ident),
            syn::Item::Type(item) => Some(&item.ident),
            syn::Item::Trait(item) => Some(&item.ident),
            syn::Item::Mod(item) => Some(&item.ident),
            _ => None,
        };
        if let Some(ident) = ident {
            names.insert(ident.to_string());
        }
    }
    (names, uses)
}

/// Every path and item the check refuses in one file.
struct Check<'n> {
    names: &'n BTreeSet<String>,
    refused: Vec<String>,
}

impl Check<'_> {
    fn allowed(&self, path: &[String]) -> bool {
        let Some(first) = path.first() else {
            return true;
        };
        self.names.contains(first)
            || PRELUDE.contains(&first.as_str())
            || ROOTS.iter().any(|root| rooted(path, root))
    }

    fn check(&mut self, path: &[String]) {
        if path.len() >= 2 && !self.allowed(path) {
            self.refused.push(path.join("::"));
        }
    }

    /// The `a::b` chains of a macro's tokens, read from their text, each
    /// checked from its first identifier.
    fn tokens(&mut self, text: &str) {
        let joined = text
            .replace(" :: ", "::")
            .replace(":: ", "::")
            .replace(" ::", "::");
        for word in joined.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':')) {
            let path: Vec<String> = word
                .trim_matches(':')
                .split("::")
                .filter(|segment| !segment.is_empty())
                .map(str::to_owned)
                .collect();
            self.check(&path);
        }
    }
}

impl<'ast> Visit<'ast> for Check<'_> {
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.leading_colon.is_some() {
            self.refused
                .push("a path from the extern prelude root".to_owned());
        }
        self.check(&segments(path));
        syn::visit::visit_path(self, path);
    }

    /// `<T>::f`: syn stores the `::` after the qualified self as a leading
    /// colon, so the path is checked from its segments alone.
    fn visit_expr_path(&mut self, expr: &'ast syn::ExprPath) {
        match &expr.qself {
            Some(qself) => {
                self.visit_type(&qself.ty);
                self.check(&segments(&expr.path));
                for segment in &expr.path.segments {
                    self.visit_path_arguments(&segment.arguments);
                }
            }
            None => syn::visit::visit_expr_path(self, expr),
        }
    }

    fn visit_type_path(&mut self, ty: &'ast syn::TypePath) {
        match &ty.qself {
            Some(qself) => {
                self.visit_type(&qself.ty);
                self.check(&segments(&ty.path));
                for segment in &ty.path.segments {
                    self.visit_path_arguments(&segment.arguments);
                }
            }
            None => syn::visit::visit_type_path(self, ty),
        }
    }

    fn visit_item_use(&mut self, _: &'ast syn::ItemUse) {}

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.refused.push(format!("static {}", item.ident));
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mac.path.is_ident("thread_local") {
            self.refused.push("thread_local!".to_owned());
        }
        syn::visit::visit_macro(self, mac);
        self.tokens(&mac.tokens.to_string());
    }
}

/// The segments of `path`, as text.
fn segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect()
}

/// Every refusal in `source`: its `use` paths outside the roots and the
/// names it defines, and its body paths and items.
fn refusals(source: &str) -> TestResult<Vec<String>> {
    let file = syn::parse_file(source)?;
    let (names, uses) = scope(&file);
    let mut check = Check {
        names: &names,
        refused: Vec::new(),
    };
    for path in uses {
        let local = path.first().is_some_and(|first| {
            file.items.iter().any(
                |item| matches!(item, syn::Item::Mod(module) if module.ident == first.as_str()),
            )
        });
        if !local && !ROOTS.iter().any(|root| rooted(&path, root)) {
            check.refused.push(format!("use {}", path.join("::")));
        }
    }
    check.visit_file(&file);
    Ok(check.refused)
}

#[test]
fn the_key_position_verifier_reads_no_outside_source() -> TestResult {
    for (name, source) in SOURCES {
        assert_eq!(refusals(source)?, Vec::<String>::new(), "{name}");
    }
    Ok(())
}

/// The check refuses a clock read in a body, in a macro and through a `use`,
/// a `static`, and a `thread_local!`, each added to a copy of `mod.rs`.
#[test]
fn the_verifier_check_refuses_a_clock_a_static_and_a_thread_local() -> TestResult {
    let (_, module) = SOURCES[5];
    let cases = [
        (
            "fn now() -> bool { std::time::SystemTime::now().elapsed().is_ok() }",
            "std::time::SystemTime::now",
        ),
        (
            "fn now() -> Vec<bool> { vec![std::time::SystemTime::now().elapsed().is_ok()] }",
            "std::time::SystemTime::now",
        ),
        ("use std::time::Instant;", "use std::time::Instant"),
        ("static EPOCH: u64 = 0;", "static EPOCH"),
        ("thread_local! { static EPOCH: u64 = 0; }", "thread_local!"),
    ];
    for (added, refused) in cases {
        let copy = format!("{module}\n{added}\n");
        let found = refusals(&copy)?;
        assert!(
            found.iter().any(|item| item == refused),
            "{added}: {found:?}"
        );
    }
    Ok(())
}
