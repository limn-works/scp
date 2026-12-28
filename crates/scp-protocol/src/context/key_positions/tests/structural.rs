//! AC1 test 20: the key-position verifier reads nothing outside the Commit
//! and the receiver's state (§9.7.1;
//! `07-trust-validation-and-capabilities.md` §7.3.1.1 "Receiver processing":
//! "No step reads a relay, a resolver, or a member's own key-event-log
//! view").
//!
//! The check is positive, over the files of `context/key_positions/`:
//! - The file set is read from the directory. Every `.rs` file other than
//!   `mod.rs` is a file `mod` item of `mod.rs` and every file `mod` item has
//!   its file; the only subdirectory is the `#[cfg(test)]` module `tests`.
//! - In each of those files, every `use` path and every path of two or more
//!   segments (macro bodies included, read from their token text) starts with
//!   one of the named items in [`ITEMS`], with `self` or `Self`, with a name
//!   the file defines or imports through a checked `use`, or with a primitive
//!   or prelude name. Outside `mod.rs`, `super` is one hop, to the
//!   `key_positions` module; `mod.rs` has no `super`.
//! - Every macro, one segment included, is in [`MACROS`].
//! - It refuses every `static` item, every `thread_local!` and every
//!   `#[path]` attribute.
//!
//! What it does not read: the files of the verifier's call path outside the
//! directory, which are `context/leaf_owner.rs`, `node/key_events.rs`,
//! `context/governance/state.rs` (`GovernanceState::holds`), `jcs.rs`, the
//! `scp-event-log` payload codec and the `scp-kel` chain and rank functions;
//! method calls, which carry no path; and attributes other than `#[path]`.

use std::collections::BTreeSet;
use std::path::Path;

use syn::visit::Visit;

use super::TestResult;

/// The module's directory.
const DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/context/key_positions");

/// The external items the verifier may name, each a whole-segment prefix of
/// a path that names the item or one of its associated items.
const ITEMS: [&str; 57] = [
    // The type of the `active_key` a replaced leaf's attestation names
    // (PQ-014): a value the Commit carries, which nothing fetches.
    "scp_crypto::composite::CompositePublicKey",
    // The governance state that decides the committer's grant, and the
    // decoded block the class check reads.
    "crate::context::governance::state::GovernanceState",
    "crate::context::governance::wire::GovernanceBody",
    // The leaf classification the merge reads.
    "crate::context::leaf_owner::KeyPositionLeaf",
    "crate::context::leaf_owner::LeafOwner",
    "crate::context::leaf_owner::SeatKind",
    // `Capability::MemberInvite`.
    "crate::context::roles::Capability",
    // The 2^53 − 1 bound.
    "crate::jcs::SafeInteger",
    "crate::jcs::UnsafeInteger",
    // The §9.10.12 frame decoder.
    "crate::node::key_events::FrameEvent",
    "crate::node::key_events::KeyEventFrame",
    "crate::node::key_events::KeyEventFrameError",
    "crate::node::key_events::decode_key_event_frame",
    // The §9.10.12 frame bound `MAX_KEY_EVENT_FRAME_BYTES` is built from.
    "crate::node::frame::MAX_RECORD_FRAME_VALUE_LEN",
    "crate::node::frame::RECORD_FRAME_PREFIX_LEN",
    "scp_did::Identifier",
    // The key state a leaf's standing reads at the head (§9.7.1, "The
    // leaf-key rule"; SCP-402).
    "scp_did::EntryRole",
    "scp_did::KeyAlgorithm",
    "scp_did::KeyCondition",
    "scp_did::StandingCommitment",
    "scp_event_log::EventType",
    "scp_event_log::leaf::Actor",
    "scp_event_log::payload::HeadPair",
    "scp_event_log::payload::Heads",
    "scp_event_log::payload::KeyPositionFieldsError",
    "scp_event_log::payload::KeyPositionRecordedFields",
    "scp_event_log::payload::KeyPositionRecordedPayload",
    "scp_event_log::payload::MAX_KEY_POSITION_PAIRS",
    "scp_event_log::payload::Staging",
    // The chain and rank items.
    "scp_kel::CheckStep",
    "scp_kel::Discarded",
    "scp_kel::EntryVerdict",
    "scp_kel::InceptionRefusal",
    "scp_kel::ResolveError",
    "scp_kel::SetResolution",
    "scp_kel::ValidatedChain",
    "scp_kel::resolve_set",
    "scp_kel::validate_entry",
    // R8's key state at a chain position, which standing reads.
    "scp_kel::key_state_at",
    "scp_kel::replay",
    "std::collections::BTreeMap",
    "std::collections::BTreeSet",
    "std::sync::Arc",
    // `key_positions_hash` (`05-contexts.md` §5.13.3).
    "sha2::Digest",
    "sha2::Sha256",
    // The lowercase hex of each digest in the hashed element.
    "hex::encode",
    // A tree installer's inputs (§9.7.1, "a member that installs a tree it
    // did not build"): the chains already fetched, which it reads as data
    // and never fetches, and the RFC 8785 positions form and digest hex it
    // decodes.
    "crate::node::chain_fetch::FetchedChains",
    "crate::node::chain_fetch::HeldTip",
    "crate::node::chain_fetch::TipFetch",
    "serde_json::Value",
    "serde_json::from_slice",
    "hex::decode_to_slice",
    // An identifier's text form, read from the positions form and from the
    // branch field's bytes (`03-identity.md` §3.1).
    "std::str::FromStr",
    "std::str::from_utf8",
    // The roots of a path inside the file.
    "self",
    "Self",
    "crate::context::key_positions",
];

/// The macros the verifier may call.
const MACROS: [&str; 2] = ["matches", "vec"];

/// Primitive and prelude names a path may start with.
const PRELUDE: [&str; 26] = [
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "isize", "bool", "char",
    "str", "String", "Vec", "Option", "Some", "None", "Result", "Ok", "Err", "Box", "Default",
    "ToString", "Iterator",
];

/// Keywords that precede a `!` that is a negation, not a macro call, in a
/// macro's token text.
const KEYWORDS: [&str; 8] = [
    "return", "if", "while", "match", "in", "else", "break", "move",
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

/// Whether `item` carries `#[cfg(test)]`.
fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

/// Every path and item the check refuses in one file.
struct Check<'n> {
    names: &'n BTreeSet<String>,
    /// Whether the file is `mod.rs`, whose `super` leaves the module.
    module_root: bool,
    refused: Vec<String>,
}

impl Check<'_> {
    fn allowed(&self, path: &[String]) -> bool {
        let Some(first) = path.first() else {
            return true;
        };
        if first == "super" {
            return !self.module_root && path.get(1).is_some_and(|next| next != "super");
        }
        self.names.contains(first)
            || PRELUDE.contains(&first.as_str())
            || ITEMS.iter().any(|root| rooted(path, root))
    }

    fn check(&mut self, path: &[String]) {
        if path.len() >= 2 && !self.allowed(path) {
            self.refused.push(path.join("::"));
        }
    }

    fn check_macro(&mut self, name: &str) {
        if !MACROS.contains(&name) {
            self.refused.push(format!("{name}!"));
        }
    }

    /// The `a::b` chains and the `name!` calls of a macro's tokens, read
    /// from their text.
    fn tokens(&mut self, text: &str) {
        let joined = text
            .replace(" :: ", "::")
            .replace(":: ", "::")
            .replace(" ::", "::");
        let words: Vec<&str> = joined.split_whitespace().collect();
        for (index, word) in words.iter().enumerate() {
            let called = words.get(index + 1) == Some(&"!")
                && words
                    .get(index + 2)
                    .is_some_and(|next| next.starts_with(['(', '[', '{']));
            for part in word.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':')) {
                let path: Vec<String> = part
                    .trim_matches(':')
                    .split("::")
                    .filter(|segment| !segment.is_empty())
                    .map(str::to_owned)
                    .collect();
                self.check(&path);
            }
            let name = word.rsplit("::").next().unwrap_or(word);
            let identifier = !name.is_empty()
                && name.chars().all(|c| c.is_alphanumeric() || c == '_')
                && !KEYWORDS.contains(&name);
            if called && identifier {
                self.check_macro(name);
            }
        }
    }
}

impl<'ast> Visit<'ast> for Check<'_> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if attr.path().is_ident("path") {
            self.refused.push("#[path]".to_owned());
        }
    }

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

    /// A `use` item's paths are checked by [`refusals`]; only its
    /// attributes are visited here.
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        for attr in &item.attrs {
            self.visit_attribute(attr);
        }
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.refused.push(format!("static {}", item.ident));
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mac.path.is_ident("thread_local") {
            self.refused.push("thread_local!".to_owned());
        }
        if let [segment] = segments(&mac.path).as_slice() {
            self.check_macro(segment);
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
/// names it defines, and its body paths, macros and items. `module_root` is
/// true for `mod.rs`.
fn refusals(source: &str, module_root: bool) -> TestResult<Vec<String>> {
    let file = syn::parse_file(source)?;
    let (names, uses) = scope(&file);
    let mut check = Check {
        names: &names,
        module_root,
        refused: Vec::new(),
    };
    for path in uses {
        let local = path.first().is_some_and(|first| {
            file.items.iter().any(
                |item| matches!(item, syn::Item::Mod(module) if module.ident == first.as_str()),
            )
        });
        if !local && !check.allowed(&path) {
            check.refused.push(format!("use {}", path.join("::")));
        }
    }
    check.visit_file(&file);
    Ok(check.refused)
}

/// One entry of the module's directory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Entry {
    File(String),
    Directory(String),
}

/// The entries of the module's directory.
fn directory() -> TestResult<BTreeSet<Entry>> {
    let mut entries = BTreeSet::new();
    for entry in std::fs::read_dir(DIRECTORY)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|name| format!("{name:?} is not UTF-8"))?;
        entries.insert(if entry.file_type()?.is_dir() {
            Entry::Directory(name)
        } else {
            Entry::File(name)
        });
    }
    Ok(entries)
}

/// The entries of `directory` that `module`'s `mod` items do not name, and
/// the file `mod` items with no file: every `.rs` file other than `mod.rs`
/// is a file `mod` item outside `#[cfg(test)]`, and every directory is a
/// `#[cfg(test)]` file `mod` item.
fn file_set_refusals(module: &str, directory: &BTreeSet<Entry>) -> TestResult<Vec<String>> {
    let file = syn::parse_file(module)?;
    let mut expected = BTreeSet::from([Entry::File("mod.rs".to_owned())]);
    for item in &file.items {
        if let syn::Item::Mod(module) = item
            && module.content.is_none()
        {
            let name = module.ident.to_string();
            expected.insert(if test_only(&module.attrs) {
                Entry::Directory(name)
            } else {
                Entry::File(format!("{name}.rs"))
            });
        }
    }
    Ok(directory
        .symmetric_difference(&expected)
        .map(|entry| format!("{entry:?}"))
        .collect())
}

/// The module's non-test source files, by name.
fn sources() -> TestResult<Vec<(String, String)>> {
    let mut sources = Vec::new();
    for entry in directory()? {
        if let Entry::File(name) = entry {
            let source = std::fs::read_to_string(Path::new(DIRECTORY).join(&name))?;
            sources.push((name, source));
        }
    }
    Ok(sources)
}

/// The source of the file `name`.
fn source(name: &str) -> TestResult<String> {
    Ok(std::fs::read_to_string(Path::new(DIRECTORY).join(name))?)
}

#[test]
fn the_key_position_verifier_reads_no_outside_source() -> TestResult {
    assert_eq!(
        file_set_refusals(&source("mod.rs")?, &directory()?)?,
        Vec::<String>::new(),
        "the file set"
    );
    let sources = sources()?;
    assert!(sources.len() >= 8, "{} files", sources.len());
    for (name, source) in sources {
        assert_eq!(
            refusals(&source, name == "mod.rs")?,
            Vec::<String>::new(),
            "{name}"
        );
    }
    Ok(())
}

/// The check refuses, each added to a copy of `mod.rs`: a clock read in a
/// body, in a macro and through a `use`; a `static` and a `thread_local!`;
/// randomness through a crate item the list does not name; `include!`,
/// `env!` and `option_env!`, alone and inside another macro; a `HashMap`;
/// and a `#[path]` module.
#[test]
fn the_verifier_check_refuses_a_clock_a_static_and_a_thread_local() -> TestResult {
    let module = source("mod.rs")?;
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
        (
            "fn fresh() { let _ = scp_kel::CustodyProbe::fresh(); }",
            "scp_kel::CustodyProbe::fresh",
        ),
        ("use scp_kel::CustodyProbe;", "use scp_kel::CustodyProbe"),
        ("fn f() { include!(\"../../x.rs\"); }", "include!"),
        ("const X: &str = env!(\"X\");", "env!"),
        ("const X: Option<&str> = option_env!(\"X\");", "option_env!"),
        ("fn f() -> Vec<&'static str> { vec![env!(\"X\")] }", "env!"),
        (
            "fn f() -> usize { std::collections::HashMap::<u8, u8>::new().iter().count() }",
            "std::collections::HashMap::new",
        ),
        (
            "use std::collections::HashMap;",
            "use std::collections::HashMap",
        ),
        ("#[path = \"../outside.rs\"] mod outside;", "#[path]"),
    ];
    for (added, refused) in cases {
        let copy = format!("{module}\n{added}\n");
        let found = refusals(&copy, true)?;
        assert!(
            found.iter().any(|item| item == refused),
            "{added}: {found:?}"
        );
    }
    Ok(())
}

/// `super` is one hop: a child file may name `super::<item>` and not
/// `super::super::…`, and `mod.rs` has no `super`.
#[test]
fn the_verifier_check_refuses_a_path_past_the_module() -> TestResult {
    let child = source("apply.rs")?;
    let module = source("mod.rs")?;
    let cases = [
        (
            &child,
            false,
            "fn f() { super::super::broadcast::x() }",
            "super::super::broadcast::x",
        ),
        (
            &child,
            false,
            "use super::super::governance::GovernanceRules;",
            "use super::super::governance::GovernanceRules",
        ),
        (
            &module,
            true,
            "fn f() { super::roles::x() }",
            "super::roles::x",
        ),
    ];
    for (file, module_root, added, refused) in cases {
        let copy = format!("{file}\n{added}\n");
        let found = refusals(&copy, module_root)?;
        assert!(
            found.iter().any(|item| item == refused),
            "{added}: {found:?}"
        );
    }
    Ok(())
}

/// A file in the directory that no `mod` item names, a `mod` item with no
/// file, and a directory other than the test module's are refused.
#[test]
fn the_verifier_check_refuses_an_unlisted_file() -> TestResult {
    let module = source("mod.rs")?;
    let mut extra = directory()?;
    extra.insert(Entry::File("foo.rs".to_owned()));
    extra.insert(Entry::Directory("bar".to_owned()));
    assert_eq!(
        file_set_refusals(&module, &extra)?,
        [
            format!("{:?}", Entry::File("foo.rs".to_owned())),
            format!("{:?}", Entry::Directory("bar".to_owned())),
        ]
    );
    let declared = format!("{module}\nmod baz;\n");
    assert_eq!(
        file_set_refusals(&declared, &directory()?)?,
        [format!("{:?}", Entry::File("baz.rs".to_owned()))]
    );
    Ok(())
}
