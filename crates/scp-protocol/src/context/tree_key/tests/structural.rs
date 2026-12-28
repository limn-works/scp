//! SCP-407 criterion 2 (b): no tree-key verifier takes a resolver or an
//! `IdentityBackend`, resolves a fragment, or reads a key-event log
//! (`09-security-model.md` §9.7.1, "Tree-key arm": "It resolves no fragment
//! and reads no key-event log").
//!
//! The check is positive, over the files of `context/tree_key/`, and over
//! the in-group verifier files [`IN_GROUP_FILES`] under their own allowed
//! set [`IN_GROUP_ITEMS`]:
//! - The file set is read from the directory. Its `.rs` files other than the
//!   test module `tests.rs` are exactly [`FILES`], and its only
//!   subdirectory is `tests`. In those files, every `mod` item is refused but
//!   `mod error;` and the `#[cfg(test)]` `mod tests;` of `mod.rs`, so no
//!   verifier code sits in an inline module or a new file. An in-group
//!   verifier file may declare only its `#[cfg(test)]` `mod tests;`.
//! - Every `use` path, at every nesting level, starts with an item of
//!   [`ITEMS`]. In `mod.rs` it may also start with `error`, `self::error`
//!   or `crate::context::tree_key`; in `error.rs`, with `super::` and a
//!   name `mod.rs` defines.
//! - A path whose segments after the first include `super` is refused.
//! - Every other path of two or more segments (a body's, a signature's, a
//!   type's, and each such word in a macro's tokens) starts with an item of
//!   [`ITEMS`], with a type, enum, trait or `use`-imported name of the
//!   file, with a primitive or prelude name of [`PRELUDE`], or, in
//!   `error.rs`, with `super` and a name `mod.rs` defines. A pattern
//!   binding or a function name admits a one-segment path only.
//! - Every one-segment path is one of those names, a binding, a function
//!   or constant of the file, or a [`PRELUDE`] name.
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
const ITEMS: [&str; 12] = [
    "std::collections::BTreeMap",
    // The whole §9.5.2 preimage a tree-key verifier checks a signature over.
    "crate::crypto::canonical::SignedPreimage",
    "scp_crypto::SignatureContext",
    "scp_crypto::composite::verify",
    "scp_crypto::composite::CompositePublicKey",
    "scp_crypto::composite::PUBLIC_KEY_LEN",
    "scp_crypto::signature_field::ScpSignature",
    "scp_did::Identifier",
    "scp_did::SigningKeyId",
    "crate::context::key_positions::AttestedKey",
    "crate::context::key_positions::LeafStanding",
    "crate::context::key_positions::StaleCause",
];

/// The in-group verifier files outside `context/tree_key/`, relative to
/// `src/`, each holding one family's digest builders and tree-key verifier.
const IN_GROUP_FILES: [&str; 4] = [
    "envelope/inner/in_group.rs",
    "crypto/sender_keys/in_group.rs",
    "context/governance/in_group.rs",
    "context/governance/event_leaf.rs",
];

/// The items an in-group verifier file may name: the tree-key arm, the
/// §9.5.1 digest type and canonical encoding, and each family's wire type
/// and existing preimage function.
const IN_GROUP_ITEMS: [&str; 53] = [
    "scp_did::SigningKeyId",
    "crate::context::tree_key::HeldRef",
    "crate::context::tree_key::LeafMaps",
    "crate::context::tree_key::TreeKeyError",
    "crate::context::tree_key::verify_in_group",
    "crate::crypto::canonical::CanonicalField",
    "crate::crypto::sender_keys::SenderKeyError",
    "crate::crypto::sender_keys::key_protocol_verify::BlockNotification",
    "crate::crypto::sender_keys::key_protocol_verify::REQUEST_NONCE_SIZE",
    "crate::crypto::sender_keys::key_protocol_verify::SenderKeyEpochAdvance",
    "crate::crypto::sender_keys::key_protocol_verify::SenderKeyRequest",
    "crate::crypto::sender_keys::key_protocol_verify::compute_block_notification_hash",
    "crate::crypto::sender_keys::key_protocol_verify::compute_epoch_advance_hash",
    "crate::envelope::EnvelopeError",
    "crate::envelope::inner::InnerEnvelope",
    "crate::envelope::inner::InnerEnvelopeParams",
    "crate::envelope::inner::check_inner_version",
    "crate::envelope::inner::compute_canonical_hash",
    "crate::envelope::inner::compute_provenance_hash",
    "std::collections::BTreeMap",
    "scp_crypto::p256::P256PublicKey",
    "scp_did::DID",
    "hex::encode",
    "crate::context::tree_key::current_leaf_in_group",
    "crate::context::governance::GovernanceContext",
    "crate::context::governance::GovernanceError",
    "crate::context::governance::ProposalId",
    "crate::context::governance::SignedVote",
    "crate::context::governance::VoteType",
    "crate::context::governance::wire::ProposalRecord",
    "crate::context::governance::wire::VoteChoice",
    "crate::context::governance::wire::VoteRecord",
    "crate::context::governance::wire::leaf_key_hash",
    "scp_event_log::leaf::Event",
    "scp_event_log::leaf::MemberLeafError",
    "scp_event_log::leaf::ReceivedLeaf",
    "scp_crypto::SignatureContext",
    "scp_crypto::composite::CompositePublicKey",
    "scp_crypto::composite::verify",
    "scp_crypto::signature_field::ScpSignature",
    "crate::context::governance::wire::LeafPreimage",
    "crate::context::governance::wire::LeafSignature",
    "crate::crypto::canonical::SignedPreimage",
    "scp_crypto::mlkem1024p384::MlKem1024P384PublicKey",
    "scp_event_log::leaf::LeafError",
    "scp_event_log::leaf::MemberLeafInputs",
    "crate::envelope::inner::inner_envelope_preimage",
    // The composite inner envelope's own fields (PQ-014): its serde derive,
    // its message type and provenance, and its forward-compatibility
    // extensions map, all values the envelope carries.
    "std::collections::HashMap",
    "serde::Deserialize",
    "serde::Serialize",
    "crate::envelope::inner::MessageType",
    "crate::envelope::inner::Provenance",
    "rmpv::Value",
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

/// The first pass, at every nesting level: the type, enum, trait and
/// `use`-imported names of the file (`types`), which may start a path of
/// any length, and its bindings, functions and constants (`values`), which
/// may only stand alone.
#[derive(Default)]
struct Names {
    types: BTreeSet<String>,
    values: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Names {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        match item {
            syn::Item::Struct(item) => {
                self.types.insert(item.ident.to_string());
            }
            syn::Item::Enum(item) => {
                self.types.insert(item.ident.to_string());
            }
            syn::Item::Type(item) => {
                self.types.insert(item.ident.to_string());
            }
            syn::Item::Trait(item) => {
                self.types.insert(item.ident.to_string());
            }
            syn::Item::Fn(item) => {
                self.values.insert(item.sig.ident.to_string());
            }
            syn::Item::Const(item) => {
                self.values.insert(item.ident.to_string());
            }
            syn::Item::Use(item) => {
                expand(&item.tree, &[], &mut Vec::new(), &mut self.types);
            }
            _ => {}
        }
        syn::visit::visit_item(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.values.insert(item.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, item);
    }

    fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
        self.values.insert(pat.ident.to_string());
        syn::visit::visit_pat_ident(self, pat);
    }

    fn visit_type_param(&mut self, param: &'ast syn::TypeParam) {
        self.types.insert(param.ident.to_string());
        syn::visit::visit_type_param(self, param);
    }
}

/// The second pass: every path and item the check refuses.
struct Check<'a> {
    /// The file's name, for the `mod`, `use` and `super` rules.
    file: &'a str,
    /// The items a path of the file may start with.
    items: &'a [&'a str],
    names: Names,
    /// The names `mod.rs` defines, which `super::` reaches from `error.rs`.
    parent: &'a BTreeSet<String>,
    refused: Vec<String>,
}

impl Check<'_> {
    /// Whether `path` is `super::` and a name `mod.rs` defines, read from
    /// `error.rs`.
    fn parent_item(&self, path: &[String]) -> bool {
        self.file == "error.rs"
            && path.first().is_some_and(|first| first == "super")
            && path.get(1).is_some_and(|name| self.parent.contains(name))
    }

    fn allowed(&self, path: &[String]) -> bool {
        let Some(first) = path.first() else {
            return true;
        };
        if path.iter().skip(1).any(|segment| segment == "super") {
            return false;
        }
        let typed = self.names.types.contains(first)
            || PRELUDE.contains(&first.as_str())
            || self.items.iter().any(|root| rooted(path, root))
            || self.parent_item(path);
        typed || (path.len() == 1 && self.names.values.contains(first))
    }

    fn check(&mut self, path: &[String]) {
        if !self.allowed(path) {
            self.refused.push(path.join("::"));
        }
    }

    /// Whether a `use` of `path` passes.
    fn use_allowed(&self, path: &[String]) -> bool {
        if path.iter().skip(1).any(|segment| segment == "super") {
            return false;
        }
        let own = self.file == "mod.rs"
            && (path.first().is_some_and(|first| first == "error")
                || rooted(path, "self::error")
                || rooted(path, "crate::context::tree_key"));
        own || self.parent_item(path) || self.items.iter().any(|root| rooted(path, root))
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
        let declared = item.content.is_none();
        let allowed = declared
            && ((self.file == "mod.rs" && name == "error")
                || (name == "tests" && test_only(&item.attrs)));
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
            if !self.use_allowed(&path) {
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

/// Every refusal in the file `file` of `context/tree_key/` whose source is
/// `source`.
fn refusals(file: &str, source: &str) -> TestResult<Vec<String>> {
    refusals_under(file, &ITEMS, source)
}

/// Every refusal in the file `file` whose source is `source`, under the
/// allowed set `items`.
fn refusals_under(file: &str, items: &[&str], source: &str) -> TestResult<Vec<String>> {
    let parsed = syn::parse_file(source)?;
    let mut names = Names::default();
    names.visit_file(&parsed);
    let parent = defined(&syn::parse_file(&self::source(FILES[0])?)?);
    let mut check = Check {
        file,
        items,
        names,
        parent: &parent,
        refused: Vec::new(),
    };
    check.visit_file(&parsed);
    Ok(check.refused)
}

/// The items `file` defines at its top level, without its imports.
fn defined(file: &syn::File) -> BTreeSet<String> {
    file.items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Struct(item) => Some(item.ident.to_string()),
            syn::Item::Enum(item) => Some(item.ident.to_string()),
            syn::Item::Fn(item) => Some(item.sig.ident.to_string()),
            syn::Item::Const(item) => Some(item.ident.to_string()),
            syn::Item::Type(item) => Some(item.ident.to_string()),
            syn::Item::Trait(item) => Some(item.ident.to_string()),
            _ => None,
        })
        .collect()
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
/// `#[path]`. So do a `use super::` item and a `self::super::` path from
/// `mod.rs`, whose `super` is `crate::context`, and a dependency path whose
/// first segment shares its name with a local binding or a function.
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
        (
            format!(
                "use super::KeyResolver;\n{}",
                copy("key_resolver: &KeyResolver")
            ),
            "use super::KeyResolver",
        ),
        (
            copy("key_resolver: &self::super::governance::KeyResolver"),
            "self::super::governance::KeyResolver",
        ),
        (
            "fn head() { let scp_did = 0; let _ = scp_did; let _ = scp_did::DID::from; }"
                .to_owned(),
            "scp_did::DID::from",
        ),
        (
            "fn scp_kel() {}\nfn head() { let _ = scp_kel::replay; }".to_owned(),
            "scp_kel::replay",
        ),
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

/// In `error.rs`, `super::` reaches the items `mod.rs` defines and nothing
/// else: `use super::LeafMap;` passes, and `use super::KeyResolver;`, a
/// `super::` path to a name `mod.rs` only imports, and a `super::super::`
/// path fail.
#[test]
fn error_rs_super_reaches_only_mod_rs_items() -> TestResult {
    let module = source(FILES[1])?;
    let with = |added: &str| refusals(FILES[1], &format!("{module}\n{added}\n"));
    assert_eq!(with("use super::LeafMap;")?, Vec::<String>::new());
    let cases = [
        ("use super::KeyResolver;", "use super::KeyResolver"),
        (
            "fn head(_: &super::AttestedKey<'_>) {}",
            "super::AttestedKey",
        ),
        (
            "fn head(_: &super::super::governance::KeyResolver) {}",
            "super::super::governance::KeyResolver",
        ),
    ];
    for (added, refused) in cases {
        let found = with(added)?;
        assert!(
            found.iter().any(|item| item == refused),
            "{added}: {found:?}"
        );
    }
    Ok(())
}

/// The source of `path`, relative to `src/`.
fn crate_source(path: &str) -> TestResult<String> {
    Ok(std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(path),
    )?)
}

/// Row 2g over the in-group verifier files: the inner envelope's and the
/// sender-key protocol's tree-key verifiers name only [`IN_GROUP_ITEMS`],
/// which hold no resolver, no `IdentityBackend`, no `scp_kel` item and no
/// `scp_identity` item.
#[test]
fn in_group_verifiers_read_no_resolver_or_key_event_log() -> TestResult {
    for file in IN_GROUP_FILES {
        assert_eq!(
            refusals_under(file, &IN_GROUP_ITEMS, &crate_source(file)?)?,
            Vec::<String>::new(),
            "{file}"
        );
    }
    Ok(())
}

/// A copy of a family verifier with a resolver parameter, a key-event log
/// read, an `IdentityBackend` or a new submodule, added to either in-group
/// file, fails the check.
#[test]
fn an_in_group_verifier_with_a_resolver_parameter_fails_the_check() -> TestResult {
    let cases = [
        (
            "pub fn verify_copy(maps: &LeafMaps, at: HeldRef, key_resolver: &crate::context::governance::KeyResolver) -> Result<(), TreeKeyError> { maps.lookup(at).map(|_| ()).ok_or(TreeKeyError::SignatureInvalid) }",
            "crate::context::governance::KeyResolver",
        ),
        (
            "fn head() { use scp_kel::replay; let _ = replay; }",
            "use scp_kel::replay",
        ),
        (
            "fn head(backend: &dyn scp_identity::IdentityBackend) { let _ = backend; }",
            "scp_identity::IdentityBackend",
        ),
        ("mod resolve;", "mod resolve"),
        ("use super::KeyResolver;", "use super::KeyResolver"),
    ];
    for file in IN_GROUP_FILES {
        let module = crate_source(file)?;
        for (added, refused) in cases {
            let found = refusals_under(file, &IN_GROUP_ITEMS, &format!("{module}\n{added}\n"))?;
            assert!(
                found.iter().any(|item| item == refused),
                "{file}: {added}: {found:?}"
            );
        }
    }
    Ok(())
}
