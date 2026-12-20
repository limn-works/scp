// The source scan `build.rs` runs, in a file of its own so that
// `tests/build_scan.rs` includes the same code and runs it on committed
// fixtures. `build.rs` states why the scan exists.
//
// What it refuses, in every `.rs` file under `src/`:
// - an `async fn`, free or in an `impl`, that carries `#[napi]` under any
//   path ending in `napi`, directly or inside `#[cfg_attr(...)]`;
// - a `use` that renames `napi`, which would let the attribute appear under
//   another name;
// - a `macro_rules!` whose body names `napi` anywhere, because the scan reads
//   source and never sees what a macro expands to;
// - a macro invocation whose tokens hold an attribute naming `napi`, for the
//   same reason, when the macro comes from outside this crate;
// - a `#[path]` on a module, directly or inside `#[cfg_attr(...)]`, that
//   resolves outside `src/`, since the scan reads `src/` only. The check is
//   lexical: it follows `..` and never reads the file system;
// - a file that does not parse, or a directory or file it cannot read.

use std::fmt;
use std::path::{Component, Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::visit::Visit;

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
                relative,
                inline_modules: Vec::new(),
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
    relative: &'a Path,
    /// The inline `mod name { .. }` blocks around the item being visited.
    inline_modules: Vec<String>,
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

    /// The directory, under `src/`, that a `#[path]` on a module declared
    /// here resolves against: the file's directory, then, inside an inline
    /// module of a file other than `mod.rs`, `lib.rs` or `main.rs`, the
    /// file's stem, then each enclosing inline module.
    fn path_base(&self) -> Vec<String> {
        let mut base: Vec<String> = self
            .relative
            .parent()
            .map(|parent| {
                parent
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        if !self.inline_modules.is_empty() {
            let stem = self
                .relative
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !matches!(stem.as_str(), "mod" | "lib" | "main") {
                base.push(stem);
            }
            base.extend(self.inline_modules.iter().cloned());
        }
        base
    }

    fn check_path(&mut self, line: usize, value: &str) {
        let mut resolved = self.path_base();
        let mut leaves = false;
        for component in Path::new(value).components() {
            match component {
                Component::Normal(part) => resolved.push(part.to_string_lossy().into_owned()),
                Component::CurDir => {}
                Component::ParentDir => {
                    if resolved.pop().is_none() {
                        leaves = true;
                        break;
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    leaves = true;
                    break;
                }
            }
        }
        if leaves {
            self.refuse(
                line,
                &format!("`#[path = \"{value}\"]` names a file outside `src/`, which the scan does not read"),
            );
        }
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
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

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        for (line, value) in path_attribute_values(&item.attrs) {
            match value {
                Some(value) => self.check_path(line, &value),
                None => self.refuse(line, "a `#[path]` whose value is not a string literal"),
            }
        }
        if item.content.is_some() {
            self.inline_modules.push(item.ident.to_string());
            syn::visit::visit_item_mod(self, item);
            self.inline_modules.pop();
        } else {
            syn::visit::visit_item_mod(self, item);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let line = mac
            .path
            .segments
            .last()
            .map_or(0, |segment| segment.ident.span().start().line);
        if mac.path.is_ident("macro_rules") {
            if names_napi(mac.tokens.clone()) {
                self.refuse(line, "a `macro_rules!` body names `napi`");
            }
        } else if holds_napi_attribute(mac.tokens.clone()) {
            self.refuse(line, "a macro invocation's tokens hold an attribute naming `napi`");
        }
        syn::visit::visit_macro(self, mac);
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

/// Each `#[path = ..]` among `attrs`, directly or inside a `cfg_attr`, with
/// its line and its string value (`None` when the value is not a string
/// literal or the `cfg_attr` list does not parse).
fn path_attribute_values(attrs: &[syn::Attribute]) -> Vec<(usize, Option<String>)> {
    let mut found = Vec::new();
    for attr in attrs {
        let line = attr.pound_token.span.start().line;
        if attr.path().is_ident("path") {
            found.push((line, meta_string(&attr.meta)));
        } else if attr.path().is_ident("cfg_attr") {
            match attr.parse_args_with(Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated) {
                Ok(metas) => {
                    for meta in metas.iter().skip(1) {
                        if meta.path().is_ident("path") {
                            found.push((line, meta_string(meta)));
                        }
                    }
                }
                Err(_) => found.push((line, None)),
            }
        }
    }
    found
}

fn meta_string(meta: &syn::Meta) -> Option<String> {
    match meta {
        syn::Meta::NameValue(syn::MetaNameValue {
            value:
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(value),
                    ..
                }),
            ..
        }) => Some(value.value()),
        _ => None,
    }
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
