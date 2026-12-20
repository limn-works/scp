// The source scan `build.rs` runs, in a file of its own so that
// `tests/build_scan.rs` includes the same code and runs it on committed
// fixtures. `build.rs` states why the scan exists.
//
// The scan reads source and never sees what a macro expands to or what a
// file outside `src/` holds, so it states what it accepts and refuses
// everything else. In every `.rs` file under `src/` it refuses:
// - an attribute on an item, or a file's inner attribute, whose path is not
//   on `ITEM_ATTRIBUTES`. The attributes inside a `#[cfg_attr(..)]` are
//   checked the same way, and a `cfg_attr` whose list does not parse is
//   refused. An attribute macro that could expand to `#[napi]` is therefore
//   refused, as is every `#[path]`, which could name a file outside `src/`;
// - a macro invocation in item or statement position whose path is not on
//   `ITEM_MACROS`;
// - `include!` in every position, since the file it reads is outside the
//   scan; `include_str!` and `include_bytes!` produce no items;
// - an `async fn`, free or in an `impl`, that carries `#[napi]` under any
//   path ending in `napi`, directly or inside `#[cfg_attr(...)]`;
// - a `use` that renames `napi`, which would let the attribute appear under
//   another name;
// - a `macro_rules!` whose body names `napi` anywhere;
// - a macro invocation whose tokens hold an attribute naming `napi`;
// - an item `syn` reads only as unparsed tokens;
// - a file that does not parse, or a directory or file it cannot read.

use std::fmt;
use std::path::{Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::visit::Visit;

/// Every attribute path an item under `src/` may carry. Each is a built-in
/// attribute or one whose expansion this crate reads:
/// - `allow`, `cfg`, `cfg_attr`, `derive`, `doc`, `inline`, `macro_export`,
///   `must_use`, `should_panic` and `test` are built into the compiler and
///   expand to no item;
/// - `napi` is the export attribute itself, refused on an `async fn`;
/// - `async_trait` and `async_trait::async_trait` rewrite each `async fn` of
///   a trait or `impl` into a boxed future and add no attribute;
/// - `tokio::test` wraps a test function in a runtime and adds no attribute.
const ITEM_ATTRIBUTES: &[&str] = &[
    "allow",
    "async_trait",
    "async_trait::async_trait",
    "cfg",
    "cfg_attr",
    "derive",
    "doc",
    "inline",
    "macro_export",
    "must_use",
    "napi",
    "should_panic",
    "test",
    "tokio::test",
];

/// Every macro an item or statement under `src/` may invoke. Each is a
/// standard or third-party macro that expands to no exported item, or a
/// `macro_rules!` macro this crate defines, whose body the scan reads:
/// - `macro_rules` defines a macro; its body is refused when it names `napi`;
/// - `host_outcome_with_value` and `crate::napi_check_handle` are this
///   crate's `macro_rules!` macros;
/// - `assert`, `assert_eq`, `assert_ne` and `panic` are the standard
///   library's and expand to an expression;
/// - `tokio::pin` and `tokio::select` expand to local bindings and an
///   expression;
/// - `tracing::debug`, `tracing::error`, `tracing::info`, `tracing::trace`
///   and `tracing::warn` expand to a logging expression.
const ITEM_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "crate::napi_check_handle",
    "host_outcome_with_value",
    "macro_rules",
    "panic",
    "tokio::pin",
    "tokio::select",
    "tracing::debug",
    "tracing::error",
    "tracing::info",
    "tracing::trace",
    "tracing::warn",
];

/// Every reason the scan refused the crate's sources.
struct Refusals(Vec<String>);

impl fmt::Debug for Refusals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "an async napi export borrows an object the host frees at exit; write a \
             synchronous `#[napi]` function that clones what it reads and returns \
             `env.spawn_future(async move {{ .. }})` (persistence spec §17.6):"
        )?;
        for refusal in &self.0 {
            writeln!(f, "  {refusal}")?;
        }
        Ok(())
    }
}

/// Scans every `.rs` file under `src` and returns each refusal.
fn scan_dir(src: &Path) -> Vec<String> {
    let mut files = Vec::new();
    let mut refusals = Vec::new();
    collect_rust_files(src, &mut files, &mut refusals);
    for file in &files {
        let relative = file.strip_prefix(src).unwrap_or(file);
        match std::fs::read_to_string(file) {
            Ok(source) => refusals.extend(scan_source(relative, &source)),
            Err(e) => refusals.push(format!(
                "src/{}: cannot read the file: {e}",
                relative.display()
            )),
        }
    }
    refusals
}

/// Scans one file's `source`, read from `relative`, its path under `src/`.
fn scan_source(relative: &Path, source: &str) -> Vec<String> {
    let shown = format!("src/{}", relative.display());
    let mut refusals = Vec::new();
    match syn::parse_file(source) {
        Ok(parsed) => {
            let mut scan = Scan {
                file: &shown,
                in_position: false,
                refusals: &mut refusals,
            };
            scan.visit_file(&parsed);
        }
        Err(e) => refusals.push(format!(
            "{shown}: does not parse, so it cannot be scanned: {e}"
        )),
    }
    refusals
}

/// Every `.rs` file under `dir`, recursively.
fn collect_rust_files(dir: &Path, files: &mut Vec<PathBuf>, refusals: &mut Vec<String>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            refusals.push(format!("{}: cannot read the directory: {e}", dir.display()));
            return;
        }
    };
    for entry in entries {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(e) => {
                refusals.push(format!("{}: cannot read an entry: {e}", dir.display()));
                continue;
            }
        };
        if path.is_dir() {
            collect_rust_files(&path, files, refusals);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

struct Scan<'a> {
    file: &'a str,
    /// Whether the macro `visit_macro` meets next is invoked in item or
    /// statement position.
    in_position: bool,
    refusals: &'a mut Vec<String>,
}

impl Scan<'_> {
    fn refuse(&mut self, line: usize, what: &str) {
        self.refusals.push(format!("{}:{line}: {what}", self.file));
    }

    fn check(&mut self, attrs: &[syn::Attribute], sig: &syn::Signature) {
        if sig.asyncness.is_some() && attrs.iter().any(is_napi_attribute) {
            let line = sig.ident.span().start().line;
            self.refuse(line, &format!("`#[napi]` on `async fn {}`", sig.ident));
        }
    }

    /// Refuses each attribute in `attrs` whose path, or the path of an
    /// attribute inside its `cfg_attr`, is not on [`ITEM_ATTRIBUTES`].
    fn check_attributes(&mut self, attrs: &[syn::Attribute]) {
        for attr in attrs {
            let line = attr.pound_token.span.start().line;
            for path in attribute_paths(&attr.meta) {
                match path {
                    Some(path) if ITEM_ATTRIBUTES.contains(&path.as_str()) => {}
                    Some(path) => self.refuse(
                        line,
                        &format!("`#[{path}]` is not on the scan's attribute list"),
                    ),
                    None => self.refuse(line, "a `#[cfg_attr]` whose attribute list does not parse"),
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        self.check_attributes(&file.attrs);
        syn::visit::visit_file(self, file);
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        match item_attributes(item) {
            Some(attrs) => self.check_attributes(attrs),
            None => self.refuse(
                item_line(item),
                "an item `syn` reads only as unparsed tokens",
            ),
        }
        self.in_position = matches!(item, syn::Item::Macro(_));
        syn::visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        let attrs: &[syn::Attribute] = match item {
            syn::ImplItem::Const(item) => &item.attrs,
            syn::ImplItem::Fn(item) => &item.attrs,
            syn::ImplItem::Type(item) => &item.attrs,
            syn::ImplItem::Macro(item) => &item.attrs,
            _ => {
                self.refuse(0, "an `impl` item `syn` reads only as unparsed tokens");
                &[]
            }
        };
        self.check_attributes(attrs);
        self.in_position = matches!(item, syn::ImplItem::Macro(_));
        syn::visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        let attrs: &[syn::Attribute] = match item {
            syn::TraitItem::Const(item) => &item.attrs,
            syn::TraitItem::Fn(item) => &item.attrs,
            syn::TraitItem::Type(item) => &item.attrs,
            syn::TraitItem::Macro(item) => &item.attrs,
            _ => {
                self.refuse(0, "a trait item `syn` reads only as unparsed tokens");
                &[]
            }
        };
        self.check_attributes(attrs);
        self.in_position = matches!(item, syn::TraitItem::Macro(_));
        syn::visit::visit_trait_item(self, item);
    }

    fn visit_foreign_item(&mut self, item: &'ast syn::ForeignItem) {
        let attrs: &[syn::Attribute] = match item {
            syn::ForeignItem::Fn(item) => &item.attrs,
            syn::ForeignItem::Static(item) => &item.attrs,
            syn::ForeignItem::Type(item) => &item.attrs,
            syn::ForeignItem::Macro(item) => &item.attrs,
            _ => {
                self.refuse(0, "a foreign item `syn` reads only as unparsed tokens");
                &[]
            }
        };
        self.check_attributes(attrs);
        self.in_position = matches!(item, syn::ForeignItem::Macro(_));
        syn::visit::visit_foreign_item(self, item);
    }

    fn visit_stmt_macro(&mut self, stmt: &'ast syn::StmtMacro) {
        self.in_position = true;
        syn::visit::visit_stmt_macro(self, stmt);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.check(&item.attrs, &item.sig);
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.check(&item.attrs, &item.sig);
        syn::visit::visit_impl_item_fn(self, item);
    }

    fn visit_use_rename(&mut self, rename: &'ast syn::UseRename) {
        if rename.ident == "napi" {
            let line = rename.ident.span().start().line;
            self.refuse(line, &format!("`use` renames `napi` to `{}`", rename.rename));
        }
        syn::visit::visit_use_rename(self, rename);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let in_position = std::mem::take(&mut self.in_position);
        let line = mac
            .path
            .segments
            .last()
            .map_or(0, |segment| segment.ident.span().start().line);
        let path = path_string(&mac.path);
        if mac.path.segments.last().is_some_and(|segment| segment.ident == "include") {
            self.refuse(line, "`include!` reads a file the scan does not read");
        } else if in_position && !ITEM_MACROS.contains(&path.as_str()) {
            self.refuse(
                line,
                &format!("`{path}!` in item or statement position is not on the scan's macro list"),
            );
        } else if mac.path.is_ident("macro_rules") {
            if names_napi(mac.tokens.clone()) {
                self.refuse(line, "a `macro_rules!` body names `napi`");
            }
        } else if holds_napi_attribute(mac.tokens.clone()) {
            self.refuse(line, "a macro invocation's tokens hold an attribute naming `napi`");
        }
        syn::visit::visit_macro(self, mac);
    }
}

/// The attributes of `item`, or `None` for an item `syn` could not parse.
fn item_attributes(item: &syn::Item) -> Option<&[syn::Attribute]> {
    Some(match item {
        syn::Item::Const(item) => &item.attrs,
        syn::Item::Enum(item) => &item.attrs,
        syn::Item::ExternCrate(item) => &item.attrs,
        syn::Item::Fn(item) => &item.attrs,
        syn::Item::ForeignMod(item) => &item.attrs,
        syn::Item::Impl(item) => &item.attrs,
        syn::Item::Macro(item) => &item.attrs,
        syn::Item::Mod(item) => &item.attrs,
        syn::Item::Static(item) => &item.attrs,
        syn::Item::Struct(item) => &item.attrs,
        syn::Item::Trait(item) => &item.attrs,
        syn::Item::TraitAlias(item) => &item.attrs,
        syn::Item::Type(item) => &item.attrs,
        syn::Item::Union(item) => &item.attrs,
        syn::Item::Use(item) => &item.attrs,
        _ => return None,
    })
}

/// The line an unparsed item starts on.
fn item_line(item: &syn::Item) -> usize {
    match item {
        syn::Item::Verbatim(tokens) => tokens
            .clone()
            .into_iter()
            .next()
            .map_or(0, |tree| tree.span().start().line),
        _ => 0,
    }
}

/// The path of the attribute `meta`, and for a `cfg_attr`, the paths of the
/// attributes in its list after the predicate, recursively. `None` stands
/// for a `cfg_attr` list that does not parse.
fn attribute_paths(meta: &syn::Meta) -> Vec<Option<String>> {
    let mut paths = vec![Some(path_string(meta.path()))];
    if meta.path().is_ident("cfg_attr") {
        let parsed = match meta {
            syn::Meta::List(list) => list
                .parse_args_with(Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
                .ok(),
            _ => None,
        };
        match parsed {
            Some(metas) => {
                for inner in metas.iter().skip(1) {
                    paths.extend(attribute_paths(inner));
                }
            }
            None => paths.push(None),
        }
    }
    paths
}

/// `path` as written, its segments joined by `::`, with a leading `::` kept.
fn path_string(path: &syn::Path) -> String {
    let segments: Vec<String> = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    let joined = segments.join("::");
    if path.leading_colon.is_some() {
        format!("::{joined}")
    } else {
        joined
    }
}

/// Whether `attr` is `#[napi]`, `#[napi(..)]`, `#[<path>::napi ..]`, or a
/// `#[cfg_attr(<predicate>, ..)]` whose attribute list holds one of those.
fn is_napi_attribute(attr: &syn::Attribute) -> bool {
    if path_is_napi(attr.path()) {
        return true;
    }
    if !attr.path().is_ident("cfg_attr") {
        return false;
    }
    // A cfg_attr list that does not parse as metas cannot be read, so it
    // counts as a napi attribute: the scan fails closed.
    attr.parse_args_with(Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .map_or(true, |metas| {
            metas.iter().skip(1).any(|meta| path_is_napi(meta.path()))
        })
}

fn path_is_napi(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|segment| segment.ident == "napi")
}

/// Whether `tokens` hold the identifier `napi` at any depth.
fn names_napi(tokens: proc_macro2::TokenStream) -> bool {
    tokens.into_iter().any(|tree| match tree {
        proc_macro2::TokenTree::Ident(ident) => ident == "napi",
        proc_macro2::TokenTree::Group(group) => names_napi(group.stream()),
        _ => false,
    })
}

/// Whether `tokens` hold, at any depth, a `#` (or `#!`) followed by a
/// bracketed group that names `napi`: an attribute such as `#[napi]`,
/// `#![napi]` or `#[cfg_attr(x, napi)]`.
fn holds_napi_attribute(tokens: proc_macro2::TokenStream) -> bool {
    let trees: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
    trees.iter().enumerate().any(|(i, tree)| match tree {
        proc_macro2::TokenTree::Punct(punct) if punct.as_char() == '#' => {
            let bang = matches!(trees.get(i + 1),
                Some(proc_macro2::TokenTree::Punct(next)) if next.as_char() == '!');
            trees.get(i + 1 + usize::from(bang)).is_some_and(|next| {
                matches!(next, proc_macro2::TokenTree::Group(group)
                    if group.delimiter() == proc_macro2::Delimiter::Bracket
                        && names_napi(group.stream()))
            })
        }
        proc_macro2::TokenTree::Group(group) => holds_napi_attribute(group.stream()),
        _ => false,
    })
}
