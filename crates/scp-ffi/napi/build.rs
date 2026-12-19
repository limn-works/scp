// Minimal napi-rs build setup. Weak napi-C stubs required by the test
// binary (but that MUST NOT be linked into the cdylib) are provided by
// the `scp-ffi-napi-test-stubs` dev-dependency — see that crate's
// build.rs for the full stub set and rationale.
//
// The script also refuses an async export (persistence spec §17.6,
// Connections at Process Exit; `.docs/standards/typescript.md` §Async exports
// own their state). napi-rs compiles `#[napi] async fn` into a future that
// reads the receiver and every borrowed class argument through a pointer
// whose lifetime the macro widens to `'static`. The host frees those objects
// when its environment tears down at process exit, whether or not a call is
// still running, so such a future reads freed memory. An export is therefore
// a synchronous `#[napi]` function that clones what the call reads and
// returns `Env::spawn_future`, whose `'static` bound the compiler checks: a
// future that borrows the receiver or an argument does not compile. Nothing
// the compiler sees can refuse `#[napi] async fn` itself, because the macro
// launders the borrow inside its own expansion, so this script parses every
// source file under `src/` and fails the build on one.
//
// What the scan reads: every `fn` item and `impl` method in every `.rs` file
// under `src/`, including inline modules, and every `use` declaration. It
// fails on an `async fn` that carries `#[napi]` under any path ending in
// `napi`, directly or inside `#[cfg_attr(...)]`, and on a `use` that renames
// `napi` (which would let the attribute appear under another name). A file
// that does not parse fails the build too. It cannot see items a
// `macro_rules!` body expands to; no macro in this crate emits a `#[napi]`
// item.

use std::fmt;
use std::path::{Path, PathBuf};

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

fn main() -> Result<(), Refusals> {
    napi_build::setup();
    println!("cargo:rerun-if-changed=src");
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| Refusals(vec!["CARGO_MANIFEST_DIR is not set".to_owned()]))?;
    let mut files = Vec::new();
    let mut refusals = Vec::new();
    collect_rust_files(&manifest_dir.join("src"), &mut files, &mut refusals);
    for file in &files {
        scan_file(&manifest_dir, file, &mut refusals);
    }
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(Refusals(refusals))
    }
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

fn scan_file(manifest_dir: &Path, file: &Path, refusals: &mut Vec<String>) {
    let shown = file
        .strip_prefix(manifest_dir)
        .unwrap_or(file)
        .display()
        .to_string();
    let source = match std::fs::read_to_string(file) {
        Ok(source) => source,
        Err(e) => {
            refusals.push(format!("{shown}: cannot read the file: {e}"));
            return;
        }
    };
    match syn::parse_file(&source) {
        Ok(parsed) => {
            let mut scan = Scan {
                file: &shown,
                refusals,
            };
            scan.visit_file(&parsed);
        }
        Err(e) => refusals.push(format!(
            "{shown}: does not parse, so it cannot be scanned: {e}"
        )),
    }
}

struct Scan<'a> {
    file: &'a str,
    refusals: &'a mut Vec<String>,
}

impl Scan<'_> {
    fn check(&mut self, attrs: &[syn::Attribute], sig: &syn::Signature) {
        if sig.asyncness.is_some() && attrs.iter().any(is_napi_attribute) {
            let line = sig.ident.span().start().line;
            self.refusals.push(format!(
                "{}:{line}: `#[napi]` on `async fn {}`",
                self.file, sig.ident
            ));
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
            self.refusals.push(format!(
                "{}:{line}: `use` renames `napi` to `{}`",
                self.file, rename.rename
            ));
        }
        syn::visit::visit_use_rename(self, rename);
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
