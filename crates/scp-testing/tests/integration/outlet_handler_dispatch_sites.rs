//! Structural check that every outlet handler dispatch site sits on a guarded path.
//!
//! Spec 07 §7.3.8 requires one invocation guard (`evaluate_all_layers`) to AND
//! every outlet authorization layer before an outlet runs (SCP-OUT-022). The
//! guard runs in the Supervisor's same-context reserve
//! (`Supervisor::invoke_outlet_with_economy`), in the same-context stream
//! open's post-input hook (`Supervisor::open_outlet_stream`), and in the
//! cross-context sagas' Prepare-A and Prepare-B. A bridge reaches a registered
//! outlet handler by reading its handler registry, so a read of a registry
//! outside a function that hands the handler to one of those paths runs an
//! outlet with no guard.
//!
//! The test parses every production Rust source under `crates/` with `syn`. It
//! finds the registries by type, not by name: a handler type is a type alias
//! for the `dyn Fn(Value) -> Result<Value, ..>` trait object, a map type is a `HashMap` or
//! `BTreeMap` whose type names a handler type (or an alias of such a map), and
//! a registry is a struct field whose type names a map type. So a renamed
//! registry field is still found. A dispatch site is a read of a registry
//! field, a destructuring pattern that binds one, or a macro whose tokens name
//! one (the parser cannot see what the macro does with it). A call of
//! `insert`, `remove` or `clear` on a registry is a write, not a site, only
//! when it is a statement whose result is discarded: `insert` and `remove`
//! return the handler they displace, so a call whose result is kept is a read.
//!
//! The test fails when a site sits in a function that [`GUARDED`] does not
//! name, when a named function holds no site (the table went stale), when it
//! finds no registry or no site at all (the check went blind), and when a named
//! function does not take the route its row names: its body calls the guarded
//! entry point, or it returns the handler to a consumer whose body calls it.
//!
//! A second check pins the guard input each guarded path builds: every call of
//! a `GuardInput` or `ResponseGuardInput` constructor sits in the function, and
//! under the match arm, that [`PATH_CONSTRUCTORS`] names for that constructor,
//! and every row has its call. A path that calls another path's constructor
//! skips a layer it carries, so it fails the check. Every reference counts
//! (a call, a qualified `<GuardInput>::` path, a function value), and a
//! renaming `use` or a type alias of either type fails it, since a reference
//! through another name would escape.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use syn::visit::Visit;

/// How a function that reads a registry hands the handler to the guard.
enum Route {
    /// The function's own body calls this method or function.
    Calls(&'static str),
    /// The function returns the handler (its return type names a handler
    /// type), and `consumer` in `file`, which receives what it returns, calls
    /// `calls`.
    ReturnsTo {
        file: &'static str,
        consumer: &'static str,
        calls: &'static str,
    },
}

/// The guarded entry points.
const SAME_CONTEXT_RESERVE: &str = "invoke_outlet_with_economy";
const SAME_CONTEXT_STREAM_OPEN: &str = "open_outlet_stream";
const CROSS_CONTEXT_SAGA: &str = "start_cross_context_outlet_invocation_saga";
const CROSS_CONTEXT_STREAMING_SAGA: &str = "start_cross_context_streaming_outlet_invocation_saga";

/// Evaluator outlets: `scp_ffi_common::challenge::invoke_evaluator_outlet`
/// runs the handler a host's `EvaluatorHost::handler` returns through the
/// same-context reserve.
const TO_EVALUATOR_INVOKER: Route = Route::ReturnsTo {
    file: "scp-ffi/common/src/challenge.rs",
    consumer: "invoke_evaluator_outlet",
    calls: SAME_CONTEXT_RESERVE,
};

/// Functions that read a handler registry and hand the handler only to a path
/// that runs the spec 07 §7.3.8 guard. Each entry is the file under `crates/`,
/// the function (a method is qualified by its impl's self type), and the route
/// to the guard.
const GUARDED: &[(&str, &str, Route)] = &[
    // Same-context unary invocation.
    (
        "scp-ffi/src/outlets.rs",
        "outlet_invoke_impl",
        Route::Calls(SAME_CONTEXT_RESERVE),
    ),
    (
        "scp-ffi/napi/src/outlets.rs",
        "outlet_invoke_on",
        Route::Calls(SAME_CONTEXT_RESERVE),
    ),
    (
        "scp-ffi/uniffi/src/bridge.rs",
        "Scp::outlet_invoke",
        Route::Calls(SAME_CONTEXT_RESERVE),
    ),
    // MCP tool calls.
    (
        "scp-ffi/src/mcp.rs",
        "FfiBridgeProvider::run_outlet",
        Route::Calls(SAME_CONTEXT_RESERVE),
    ),
    (
        "scp-ffi/uniffi/src/bridge.rs",
        "McpUniFfiBridgeProvider::run_outlet",
        Route::Calls(SAME_CONTEXT_RESERVE),
    ),
    // Evaluator outlets.
    (
        "scp-ffi/src/trust.rs",
        "PyEvaluatorHost::handler",
        TO_EVALUATOR_INVOKER,
    ),
    (
        "scp-ffi/napi/src/trust.rs",
        "NapiEvaluatorHost::handler",
        TO_EVALUATOR_INVOKER,
    ),
    (
        "scp-ffi/uniffi/src/bridge.rs",
        "UniffiEvaluatorHost::handler",
        TO_EVALUATOR_INVOKER,
    ),
    // Cross-context unary saga.
    (
        "scp-ffi/src/outlets.rs",
        "outlet_invoke_cross_context_saga_impl",
        Route::Calls(CROSS_CONTEXT_SAGA),
    ),
    (
        "scp-ffi/napi/src/outlets.rs",
        "outlet_invoke_cross_context_saga_on",
        Route::Calls(CROSS_CONTEXT_SAGA),
    ),
    (
        "scp-ffi/uniffi/src/bridge.rs",
        "Scp::outlet_invoke_cross_context_saga",
        Route::Calls(CROSS_CONTEXT_SAGA),
    ),
    // Same-context stream open: `Supervisor::open_outlet_stream` runs the
    // guard in the stream's post-input hook, before the pump spawns.
    (
        "scp-ffi/src/outlet_stream.rs",
        "outlet_stream_open_impl",
        Route::Calls(SAME_CONTEXT_STREAM_OPEN),
    ),
    (
        "scp-ffi/napi/src/outlet_stream.rs",
        "outlet_stream_open_on",
        Route::Calls(SAME_CONTEXT_STREAM_OPEN),
    ),
    (
        "scp-ffi/uniffi/src/outlet_stream.rs",
        "outlet_stream_open_impl",
        Route::Calls(SAME_CONTEXT_STREAM_OPEN),
    ),
    // Cross-context streaming saga.
    (
        "scp-ffi/src/outlet_stream.rs",
        "outlet_streaming_saga_open_impl",
        Route::Calls(CROSS_CONTEXT_STREAMING_SAGA),
    ),
    (
        "scp-ffi/napi/src/outlet_stream.rs",
        "outlet_streaming_saga_open_on",
        Route::Calls(CROSS_CONTEXT_STREAMING_SAGA),
    ),
    (
        "scp-ffi/uniffi/src/outlet_stream.rs",
        "outlet_streaming_saga_open_impl",
        Route::Calls(CROSS_CONTEXT_STREAMING_SAGA),
    ),
];

/// Methods that register or drop a handler.
const WRITE_METHODS: &[&str] = &["insert", "remove", "clear"];

/// Methods a write may pass through between the field and the write call: lock
/// and poison handling.
const LOCK_METHODS: &[&str] = &[
    "lock",
    "write",
    "expect",
    "unwrap",
    "unwrap_or_else",
    "borrow_mut",
];

/// Map types a registry is built on.
const MAP_TYPES: &[&str] = &["HashMap", "BTreeMap"];

/// True when a cfg predicate holds only if `test` or `feature = "testing"`
/// holds, so the item compiles into no shipped build. `all(..)` implies the
/// gate when any child does; `any(..)` only when every child does.
fn implies_harness(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(p) => p.is_ident("test"),
        syn::Meta::NameValue(nv) => {
            nv.path.is_ident("feature")
                && matches!(
                    &nv.value,
                    syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }) if s.value() == "testing"
                )
        }
        syn::Meta::List(list) => {
            let Ok(nested) = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            ) else {
                return false;
            };
            if list.path.is_ident("all") {
                nested.iter().any(implies_harness)
            } else if list.path.is_ident("any") {
                !nested.is_empty() && nested.iter().all(implies_harness)
            } else {
                false
            }
        }
    }
}

fn attrs_gated(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Meta>()
                .is_ok_and(|meta| implies_harness(&meta))
    })
}

/// Every identifier in `tokens`, nested groups included.
fn token_idents(tokens: proc_macro2::TokenStream, out: &mut BTreeSet<String>) {
    for tt in tokens {
        match tt {
            proc_macro2::TokenTree::Ident(ident) => {
                out.insert(ident.to_string());
            }
            proc_macro2::TokenTree::Group(group) => token_idents(group.stream(), out),
            _ => {}
        }
    }
}

fn type_idents(ty: &syn::Type) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    token_idents(quote::ToTokens::to_token_stream(ty), &mut out);
    out
}

/// True when `ty` holds the outlet handler trait object, a
/// `dyn Fn(Value) -> Result<Value, ..>`.
fn holds_handler_trait_object(ty: &syn::Type) -> bool {
    #[derive(Default)]
    struct Finder(bool);
    impl<'ast> Visit<'ast> for Finder {
        fn visit_type_trait_object(&mut self, t: &'ast syn::TypeTraitObject) {
            self.0 |= t.bounds.iter().any(|bound| {
                let syn::TypeParamBound::Trait(tb) = bound else {
                    return false;
                };
                tb.path.segments.last().is_some_and(|seg| {
                    let syn::PathArguments::Parenthesized(args) = &seg.arguments else {
                        return false;
                    };
                    let takes_value = args.inputs.len() == 1
                        && args.inputs.iter().all(|i| type_idents(i).contains("Value"));
                    let returns_value = matches!(&args.output, syn::ReturnType::Type(_, out)
                    if type_idents(out).is_superset(&BTreeSet::from(
                        ["Result".to_owned(), "Value".to_owned()],
                    )));
                    seg.ident == "Fn" && takes_value && returns_value
                })
            });
            syn::visit::visit_type_trait_object(self, t);
        }
    }
    let mut finder = Finder::default();
    finder.visit_type(ty);
    finder.0
}

/// The type aliases, struct fields and handler-typed items of one file outside
/// test-only code.
#[derive(Default)]
struct TypeCollector {
    aliases: Vec<(String, syn::Type)>,
    fields: Vec<(String, syn::Type)>,
}

impl<'ast> Visit<'ast> for TypeCollector {
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        if !attrs_gated(&m.attrs) {
            syn::visit::visit_item_mod(self, m);
        }
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if !attrs_gated(&f.attrs) {
            syn::visit::visit_item_fn(self, f);
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        if !attrs_gated(&i.attrs) {
            syn::visit::visit_item_impl(self, i);
        }
    }

    fn visit_item_type(&mut self, t: &'ast syn::ItemType) {
        if !attrs_gated(&t.attrs) {
            self.aliases.push((t.ident.to_string(), (*t.ty).clone()));
        }
    }

    fn visit_item_struct(&mut self, s: &'ast syn::ItemStruct) {
        if attrs_gated(&s.attrs) {
            return;
        }
        for field in &s.fields {
            if let Some(ident) = &field.ident
                && !attrs_gated(&field.attrs)
            {
                self.fields.push((ident.to_string(), field.ty.clone()));
            }
        }
    }
}

/// The handler types the registries hold, the map aliases over them, and the
/// registry field names.
#[derive(Debug, Default)]
struct Registries {
    handler_types: BTreeSet<String>,
    map_aliases: BTreeSet<String>,
    fields: BTreeSet<String>,
}

impl Registries {
    /// Finds the handler aliases, the map aliases and the registry fields of
    /// `files`, which together hold every alias a registry's type names.
    fn of(files: &[&syn::File]) -> Self {
        let mut types = TypeCollector::default();
        for file in files {
            if !attrs_gated(&file.attrs) {
                types.visit_file(file);
            }
        }
        let handler_types: BTreeSet<String> = types
            .aliases
            .iter()
            .filter(|(_, ty)| holds_handler_trait_object(ty))
            .map(|(name, _)| name.clone())
            .collect();
        let is_map_of_handlers = |ty: &syn::Type, map_aliases: &BTreeSet<String>| {
            let idents = type_idents(ty);
            let names_map = idents
                .iter()
                .any(|i| MAP_TYPES.contains(&i.as_str()) || map_aliases.contains(i));
            let names_handler =
                holds_handler_trait_object(ty) || !idents.is_disjoint(&handler_types);
            names_map && (names_handler || !idents.is_disjoint(map_aliases))
        };
        // A map alias may name another map alias, so grow the set to a fixed
        // point.
        let mut map_aliases = BTreeSet::new();
        loop {
            let before = map_aliases.len();
            for (name, ty) in &types.aliases {
                if is_map_of_handlers(ty, &map_aliases) {
                    map_aliases.insert(name.clone());
                }
            }
            if map_aliases.len() == before {
                break;
            }
        }
        let fields = types
            .fields
            .iter()
            .filter(|(_, ty)| is_map_of_handlers(ty, &map_aliases))
            .map(|(name, _)| name.clone())
            .collect();
        Self {
            handler_types,
            map_aliases,
            fields,
        }
    }
}

fn self_type_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(|| "?".to_owned(), |s| s.ident.to_string()),
        _ => "?".to_owned(),
    }
}

/// Collects the qualified name of the function holding each dispatch site.
struct SiteCollector<'r> {
    fields: &'r BTreeSet<String>,
    impl_stack: Vec<String>,
    fn_stack: Vec<String>,
    /// Field expressions that are the receiver of a discarded write; compared
    /// by address within one parsed file.
    writes: Vec<*const syn::ExprField>,
    sites: Vec<String>,
}

impl SiteCollector<'_> {
    fn record(&mut self) {
        let name = self
            .fn_stack
            .last()
            .cloned()
            .unwrap_or_else(|| "<no enclosing fn>".to_owned());
        self.sites.push(name);
    }

    fn is_registry(&self, member: &syn::Member) -> bool {
        matches!(member, syn::Member::Named(ident) if self.fields.contains(&ident.to_string()))
    }

    /// Marks the registry field a discarded write statement writes through.
    fn mark_discarded_write(&mut self, call: &syn::ExprMethodCall) {
        if !WRITE_METHODS.iter().any(|m| call.method == m) {
            return;
        }
        let mut receiver: &syn::Expr = &call.receiver;
        loop {
            match receiver {
                syn::Expr::MethodCall(inner) if LOCK_METHODS.iter().any(|m| inner.method == m) => {
                    receiver = &inner.receiver;
                }
                syn::Expr::Try(t) => receiver = &t.expr,
                syn::Expr::Paren(p) => receiver = &p.expr,
                syn::Expr::Field(field) if self.is_registry(&field.member) => {
                    self.writes.push(std::ptr::from_ref(field));
                    break;
                }
                _ => break,
            }
        }
    }
}

impl<'ast> Visit<'ast> for SiteCollector<'_> {
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        if !attrs_gated(&m.attrs) {
            syn::visit::visit_item_mod(self, m);
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        if attrs_gated(&i.attrs) {
            return;
        }
        self.impl_stack.push(self_type_name(&i.self_ty));
        syn::visit::visit_item_impl(self, i);
        self.impl_stack.pop();
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if attrs_gated(&f.attrs) {
            return;
        }
        self.fn_stack.push(f.sig.ident.to_string());
        syn::visit::visit_item_fn(self, f);
        self.fn_stack.pop();
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if attrs_gated(&f.attrs) {
            return;
        }
        let owner = self.impl_stack.last().cloned().unwrap_or_default();
        self.fn_stack.push(format!("{owner}::{}", f.sig.ident));
        syn::visit::visit_impl_item_fn(self, f);
        self.fn_stack.pop();
    }

    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        if let syn::Stmt::Expr(syn::Expr::MethodCall(call), Some(_)) = stmt {
            self.mark_discarded_write(call);
        }
        syn::visit::visit_stmt(self, stmt);
    }

    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        if self.is_registry(&field.member) && !self.writes.contains(&std::ptr::from_ref(field)) {
            self.record();
        }
        syn::visit::visit_expr_field(self, field);
    }

    fn visit_pat_struct(&mut self, pat: &'ast syn::PatStruct) {
        if pat.fields.iter().any(|fp| self.is_registry(&fp.member)) {
            self.record();
        }
        syn::visit::visit_pat_struct(self, pat);
    }

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        let mut idents = BTreeSet::new();
        token_idents(m.tokens.clone(), &mut idents);
        if !idents.is_disjoint(self.fields) {
            self.record();
        }
        syn::visit::visit_macro(self, m);
    }
}

/// The qualified function names holding a dispatch site in `file`, one per site.
fn sites_in_file(file: &syn::File, registries: &Registries) -> Vec<String> {
    if attrs_gated(&file.attrs) {
        return Vec::new();
    }
    let mut collector = SiteCollector {
        fields: &registries.fields,
        impl_stack: Vec::new(),
        fn_stack: Vec::new(),
        writes: Vec::new(),
        sites: Vec::new(),
    };
    collector.visit_file(file);
    collector.sites
}

/// The functions of one file outside test-only code, by qualified name: each
/// one's signature and body.
#[derive(Default)]
struct FnIndex<'ast> {
    impl_stack: Vec<String>,
    fns: BTreeMap<String, Vec<(&'ast syn::Signature, &'ast syn::Block)>>,
}

impl<'ast> Visit<'ast> for FnIndex<'ast> {
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        if !attrs_gated(&m.attrs) {
            syn::visit::visit_item_mod(self, m);
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        if attrs_gated(&i.attrs) {
            return;
        }
        self.impl_stack.push(self_type_name(&i.self_ty));
        syn::visit::visit_item_impl(self, i);
        self.impl_stack.pop();
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if attrs_gated(&f.attrs) {
            return;
        }
        self.fns
            .entry(f.sig.ident.to_string())
            .or_default()
            .push((&f.sig, &f.block));
        syn::visit::visit_item_fn(self, f);
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if attrs_gated(&f.attrs) {
            return;
        }
        let owner = self.impl_stack.last().cloned().unwrap_or_default();
        self.fns
            .entry(format!("{owner}::{}", f.sig.ident))
            .or_default()
            .push((&f.sig, &f.block));
        syn::visit::visit_impl_item_fn(self, f);
    }
}

fn fn_index(file: &syn::File) -> FnIndex<'_> {
    let mut index = FnIndex::default();
    if !attrs_gated(&file.attrs) {
        index.visit_file(file);
    }
    index
}

/// True when `block` calls a method or function named `name`, in a closure or
/// async block it holds included, or names it as an identifier in a macro.
fn block_calls(block: &syn::Block, name: &str) -> bool {
    struct Finder<'n> {
        name: &'n str,
        found: bool,
    }
    impl<'ast> Visit<'ast> for Finder<'_> {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            self.found |= call.method == self.name;
            syn::visit::visit_expr_method_call(self, call);
        }
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(p) = &*call.func {
                self.found |= p.path.segments.last().is_some_and(|s| s.ident == self.name);
            }
            syn::visit::visit_expr_call(self, call);
        }
        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            let mut idents = BTreeSet::new();
            token_idents(m.tokens.clone(), &mut idents);
            self.found |= idents.contains(self.name);
            syn::visit::visit_macro(self, m);
        }
    }
    let mut finder = Finder { name, found: false };
    finder.visit_block(block);
    finder.found
}

/// True when `sig` returns a type that names one of `handler_types`.
fn returns_handler(sig: &syn::Signature, handler_types: &BTreeSet<String>) -> bool {
    matches!(&sig.output, syn::ReturnType::Type(_, ty) if !type_idents(ty).is_disjoint(handler_types))
}

/// The ways `function` in `file` does not take `route`, one line each.
fn route_faults(
    parsed: &BTreeMap<String, syn::File>,
    registries: &Registries,
    file: &str,
    function: &str,
    route: &Route,
) -> Vec<String> {
    let Some(source) = parsed.get(file) else {
        return vec![format!("crates/{file} was not parsed")];
    };
    let index = fn_index(source);
    let Some(defs) = index.fns.get(function) else {
        return vec![format!("crates/{file} defines no `{function}`")];
    };
    let mut faults = Vec::new();
    for (sig, block) in defs {
        match route {
            Route::Calls(entry) => {
                if !block_calls(block, entry) {
                    faults.push(format!(
                        "crates/{file}: `{function}` does not call `{entry}`"
                    ));
                }
            }
            Route::ReturnsTo {
                file: consumer_file,
                consumer,
                calls,
            } => {
                if !returns_handler(sig, &registries.handler_types) {
                    faults.push(format!(
                        "crates/{file}: `{function}` does not return a handler type {:?}",
                        registries.handler_types
                    ));
                }
                let consumer_defs = parsed.get(*consumer_file).map_or(0, |f| {
                    fn_index(f).fns.get(*consumer).map_or(0, |defs| {
                        defs.iter().filter(|(_, b)| block_calls(b, calls)).count()
                    })
                });
                if consumer_defs == 0 {
                    faults.push(format!(
                        "crates/{consumer_file}: `{consumer}`, which `{function}` returns its handler to, does not call `{calls}`"
                    ));
                }
            }
        }
    }
    faults
}

/// True when `path` is production source: under its crate's `src/` (not
/// `tests/`, `benches/` or `examples/`), and not a `tests.rs` or `*_tests.rs`
/// module file, which the crates declare only under `#[cfg(test)]`.
fn is_production_source(path: &Path) -> bool {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem == "tests" || stem.ends_with("_tests") {
        return false;
    }
    let mut dir = path.parent();
    while let Some(d) = dir {
        if d.join("Cargo.toml").is_file() {
            return path.strip_prefix(d).is_ok_and(|rel| {
                rel.components().next() == Some(std::path::Component::Normal("src".as_ref()))
            });
        }
        dir = d.parent();
    }
    false
}

/// Every `.rs` file under `dir`. A directory or entry it cannot read is an
/// error, so an unreadable tree never passes as one with no dispatch site.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if entry.file_type()?.is_dir() {
            if name != "target" && name != "node_modules" {
                rust_files(&path, out)?;
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The repository root. A path outside this crate is formed only as
/// `workspace_root().join` of a literal, the form
/// scripts/tests/ci-gate/ci_gate_selftest.py reads to route a change to it to
/// this test.
fn workspace_root() -> Result<PathBuf, String> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .ok_or("scp-testing sits at crates/scp-testing")?
        .to_path_buf())
}

/// Every production source under `crates/`, keyed by its path under
/// `crates/`.
fn production_sources(crates_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut files = Vec::new();
    rust_files(crates_dir, &mut files).map_err(|e| format!("walking crates/: {e}"))?;
    let mut sources = BTreeMap::new();
    for path in files.iter().filter(|p| is_production_source(p)) {
        let rel = path
            .strip_prefix(crates_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let src = std::fs::read_to_string(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        sources.insert(rel, src);
    }
    Ok(sources)
}

/// Parses each source not yet in `parsed` whose text holds one of `words`
/// or whose path is in `paths`; returns how many it added.
fn parse_naming(
    sources: &BTreeMap<String, String>,
    words: &BTreeSet<String>,
    paths: &BTreeSet<&str>,
    parsed: &mut BTreeMap<String, syn::File>,
) -> Result<usize, String> {
    let mut added = 0;
    for (rel, src) in sources {
        if parsed.contains_key(rel)
            || !(paths.contains(rel.as_str()) || words.iter().any(|w| src.contains(w.as_str())))
        {
            continue;
        }
        let file = syn::parse_file(src).map_err(|e| format!("crates/{rel} does not parse: {e}"))?;
        parsed.insert(rel.clone(), file);
        added += 1;
    }
    Ok(added)
}

/// Parses the production sources that can hold a handler type, a registry,
/// a site, a row's function or a route's consumer, and finds the
/// registries in them. A handler alias writes the `dyn Fn(` trait object; a
/// map alias or registry field names a handler type, a map alias or the
/// trait object; a site names a registry field. So the parse widens from the
/// files that write the trait object until no new file names a found name,
/// and a file that names none of them holds none of them.
fn parse_candidates(
    crates_dir: &Path,
) -> Result<(BTreeMap<String, syn::File>, Registries), String> {
    let sources = production_sources(crates_dir)?;
    let paths: BTreeSet<&str> = GUARDED
        .iter()
        .flat_map(|(file, _, route)| match route {
            Route::Calls(_) => vec![*file],
            Route::ReturnsTo { file: consumer, .. } => vec![*file, *consumer],
        })
        .collect();
    let mut parsed = BTreeMap::new();
    parse_naming(
        &sources,
        &BTreeSet::from(["dyn Fn(".to_owned()]),
        &paths,
        &mut parsed,
    )?;
    loop {
        let registries = Registries::of(&parsed.values().collect::<Vec<_>>());
        let words: BTreeSet<String> = registries
            .handler_types
            .iter()
            .chain(&registries.map_aliases)
            .chain(&registries.fields)
            .cloned()
            .collect();
        if parse_naming(&sources, &words, &paths, &mut parsed)? == 0 {
            return Ok((parsed, registries));
        }
    }
}

#[test]
fn outlet_handler_dispatch_sites_are_guarded() -> Result<(), String> {
    let crates_dir = workspace_root()?.join("crates");
    let (parsed, registries) = parse_candidates(&crates_dir)?;
    assert!(
        !registries.fields.is_empty(),
        "found no struct field whose type is a map of outlet handlers under \
         crates/ (handler types {:?}); the registry changed shape and this test \
         checks nothing",
        registries.handler_types
    );

    let named: BTreeSet<(String, String)> = GUARDED
        .iter()
        .map(|(file, func, _)| ((*file).to_owned(), (*func).to_owned()))
        .collect();

    let mut found: BTreeSet<(String, String)> = BTreeSet::new();
    let mut total = 0usize;
    let mut unguarded = Vec::new();
    for (rel, file) in &parsed {
        for func in sites_in_file(file, &registries) {
            total += 1;
            let key = (rel.clone(), func);
            if !named.contains(&key) {
                unguarded.push(format!("crates/{}: {}", key.0, key.1));
            }
            found.insert(key);
        }
    }

    assert!(
        total > 0,
        "found no read of a handler registry ({:?}) under crates/; this test \
         checks nothing",
        registries.fields
    );
    assert!(
        unguarded.is_empty(),
        "these functions read a registered outlet handler but are not named as \
         handing it to the spec 07 §7.3.8 guarded path \
         (Supervisor::invoke_outlet_with_economy, Supervisor::open_outlet_stream \
         or a cross-context saga). Route the invocation through that path, then \
         name the function in GUARDED:\n{}",
        unguarded.join("\n")
    );
    let stale: Vec<String> = named
        .difference(&found)
        .map(|(file, func)| format!("crates/{file}: {func}"))
        .collect();
    assert!(
        stale.is_empty(),
        "these named functions read no handler registry; remove them from the \
         table:\n{}",
        stale.join("\n")
    );
    let off_route: Vec<String> = GUARDED
        .iter()
        .flat_map(|(file, func, route)| route_faults(&parsed, &registries, file, func, route))
        .collect();
    assert!(
        off_route.is_empty(),
        "these named functions do not take the route to the guard their row \
         names:\n{}",
        off_route.join("\n")
    );
    Ok(())
}

const FIXTURE: &str = r#"
    type Handler = Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>;
    type HandlerMap = std::collections::HashMap<String, Handler>;
    struct Rt { handlers_by_name: HashMap<String, Handler>, other: HashMap<String, u8> }
    struct Ui { registry: Mutex<HandlerMap> }
    struct Bare { inline: BTreeMap<String, Arc<dyn Fn(Value) -> Result<Value, String>>> }
    fn dispatch(rt: &Rt) { let _ = rt.handlers_by_name.get("a").cloned(); }
    impl Host { fn handler(&self) { let h = self.ui.registry.lock(); } }
    fn in_macro(rt: &Rt) { tracing::info!("{:?}", rt.handlers_by_name); }
    fn in_closure(rt: &Rt) { let f = || rt.handlers_by_name.len(); }
    fn inline_map(b: &Bare) { b.inline.get("a"); }
    fn destructured(rt: Rt) { let Rt { handlers_by_name: h, .. } = rt; }
    fn displaced(rt: &mut Rt) { let old = rt.handlers_by_name.insert(k, v); }
    fn displaced_tail(rt: &mut Rt) -> Option<Handler> { rt.handlers_by_name.remove(k) }
    fn not_a_registry(rt: &Rt) { rt.other.get("a"); }
    fn register(rt: &mut Rt) { rt.handlers_by_name.insert(k, v); }
    fn register_locked(ui: &Ui) { ui.registry.lock().expect("lock").insert(k, v); }
    fn drop_one(rt: &mut Rt) { rt.handlers_by_name.remove(k); }
    #[cfg(test)]
    mod tests { fn t(rt: &Rt) { rt.handlers_by_name.get("a"); } }
    #[cfg(feature = "testing")]
    fn harness(rt: &Rt) { rt.handlers_by_name.get("a"); }
    #[cfg(any(test, feature = "other"))]
    fn shipped(rt: &Rt) { rt.handlers_by_name.get("a"); }
"#;

/// The collector finds registries by their handler value type (a renamed
/// field, a map alias behind a lock, an inline trait object) and reports a
/// plain read, a read in a method qualified by its self type, in a macro, in a
/// closure, through a destructuring pattern, and a write whose displaced
/// handler is kept. It skips a map of other values, a discarded write, and
/// code under a test-only cfg. A pass above therefore means the table matches
/// the reads, not that the collector is blind.
#[test]
fn collector_finds_registries_by_type_and_reports_every_read() -> syn::Result<()> {
    let file = syn::parse_file(FIXTURE)?;
    let registries = Registries::of(&[&file]);
    assert_eq!(
        registries.fields,
        BTreeSet::from([
            "handlers_by_name".to_owned(),
            "inline".to_owned(),
            "registry".to_owned()
        ])
    );
    let mut sites = sites_in_file(&file, &registries);
    sites.sort();
    assert_eq!(
        sites,
        vec![
            "Host::handler".to_owned(),
            "destructured".to_owned(),
            "dispatch".to_owned(),
            "displaced".to_owned(),
            "displaced_tail".to_owned(),
            "in_closure".to_owned(),
            "in_macro".to_owned(),
            "inline_map".to_owned(),
            "shipped".to_owned(),
        ]
    );
    Ok(())
}

/// A route holds only when the body calls the entry point, a closure or async
/// block in it included; a comment or string naming it does not count. A
/// handler-returning host holds only when it returns a handler type and its
/// consumer calls the entry point.
#[test]
fn route_check_requires_a_call_of_the_entry_point() -> syn::Result<()> {
    let src = r#"
        type Handler = Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>;
        struct Rt { handlers: HashMap<String, Handler> }
        fn guarded(sup: &Sup) { let f = async move { sup.invoke_outlet_with_economy(a).await }; }
        fn by_path() { Supervisor::open_outlet_stream(a); }
        // invoke_outlet_with_economy
        fn named_only() { let s = "invoke_outlet_with_economy"; }
        impl Host { fn handler(&self) -> Option<Handler> { None } }
        impl Liar { fn handler(&self) -> Option<u8> { None } }
        fn consumer(h: Option<Handler>) { sup.invoke_outlet_with_economy(h); }
        fn bad_consumer(h: Option<Handler>) { h.map(|f| f(v)); }
    "#;
    let parsed = BTreeMap::from([("f.rs".to_owned(), syn::parse_file(src)?)]);
    let registries = Registries::of(&parsed.values().collect::<Vec<_>>());
    let faults =
        |function: &str, route: &Route| route_faults(&parsed, &registries, "f.rs", function, route);
    assert_eq!(
        faults("guarded", &Route::Calls(SAME_CONTEXT_RESERVE)),
        [] as [String; 0]
    );
    assert_eq!(
        faults("by_path", &Route::Calls(SAME_CONTEXT_STREAM_OPEN)),
        [] as [String; 0]
    );
    assert_eq!(
        faults("named_only", &Route::Calls(SAME_CONTEXT_RESERVE)).len(),
        1
    );
    assert_eq!(
        faults("guarded", &Route::Calls(CROSS_CONTEXT_SAGA)).len(),
        1
    );
    assert_eq!(
        faults("absent", &Route::Calls(SAME_CONTEXT_RESERVE)).len(),
        1
    );
    let to = |consumer: &'static str| Route::ReturnsTo {
        file: "f.rs",
        consumer,
        calls: SAME_CONTEXT_RESERVE,
    };
    assert_eq!(faults("Host::handler", &to("consumer")), [] as [String; 0]);
    assert_eq!(faults("Liar::handler", &to("consumer")).len(), 1);
    assert_eq!(faults("Host::handler", &to("bad_consumer")).len(), 1);
    Ok(())
}

/// Only a crate's `src/` counts as production, and `tests.rs` module files do
/// not.
#[test]
fn production_source_excludes_test_targets_and_test_modules() -> Result<(), String> {
    let ffi = workspace_root()?.join("crates/scp-ffi");
    assert!(is_production_source(&ffi.join("src/outlets.rs")));
    assert!(is_production_source(&ffi.join("uniffi/src/bridge.rs")));
    assert!(!is_production_source(&ffi.join("tests/e2e_bridge.rs")));
    assert!(!is_production_source(
        &ffi.join("uniffi/src/outlet_stream/tests.rs")
    ));
    let runtime = workspace_root()?.join("crates/scp-runtime");
    assert!(!is_production_source(&runtime.join("examples/outlets.rs")));
    Ok(())
}

/// Each guarded path's guard-input constructor (`scp_protocol` `guard.rs`):
/// the file under `crates/`, the function that builds the input, the match-arm
/// pattern identifier the call sits under when the function serves two paths
/// (`None` when it serves one), the type and the constructor. A constructor
/// fixes the layers its path does not carry, so a path that calls another
/// path's constructor skips a layer it carries.
const PATH_CONSTRUCTORS: &[(&str, &str, Option<&str>, &str, &str)] = &[
    // Same-context unary reserve, and the unary Prepare-A through the same
    // reserve (its `ReserveLayers::CallerInterface` arm).
    (
        "scp-runtime-outlets/src/helpers.rs",
        "reserve_outlet_economy",
        Some("SameContext"),
        "GuardInput",
        "same_context_reserve",
    ),
    (
        "scp-runtime-outlets/src/helpers.rs",
        "reserve_outlet_economy",
        Some("CallerInterface"),
        "GuardInput",
        "prepare_a",
    ),
    // Same-context stream open.
    (
        "scp-runtime-core/src/context/shared/outlets.rs",
        "build_stream_post_input_hook",
        None,
        "GuardInput",
        "same_context_stream_open",
    ),
    // Streaming Prepare-A.
    (
        "scp-runtime-saga/src/handler.rs",
        "prepare_a_streaming",
        None,
        "GuardInput",
        "prepare_a_stream",
    ),
    // Prepare-B, unary and streaming.
    (
        "scp-runtime-saga/src/handler.rs",
        "validate_inbound_policy",
        Some("Unary"),
        "GuardInput",
        "prepare_b_unary",
    ),
    (
        "scp-runtime-saga/src/handler.rs",
        "validate_inbound_policy",
        Some("Streaming"),
        "GuardInput",
        "prepare_b_stream",
    ),
    // Commit-B before signing, then the provenance layers after it, and the
    // streaming seal's chunk checks.
    (
        "scp-runtime-saga/src/handler.rs",
        "commit_b_first_settle",
        None,
        "ResponseGuardInput",
        "commit_b_before_signing",
    ),
    (
        "scp-runtime-saga/src/handler.rs",
        "receipt_provenance_refusal",
        None,
        "ResponseGuardInput",
        "with_provenance",
    ),
    (
        "scp-runtime-core/src/context/outlets/invoke.rs",
        "run_streaming_saga_seal_task",
        None,
        "ResponseGuardInput",
        "with_provenance",
    ),
];

/// One reference to a guard-input constructor (a call, or the constructor
/// taken as a function value): the enclosing function, the identifiers of the
/// match-arm patterns it sits under, the type, the constructor.
type ConstructorCall = (String, BTreeSet<String>, String, String);

/// The two guard-input types whose constructors the table pins.
const GUARD_INPUT_TYPES: [&str; 2] = ["GuardInput", "ResponseGuardInput"];

/// Collects every reference to `GuardInput::<ctor>` / `ResponseGuardInput::<ctor>`
/// outside test-only code, through a plain or a qualified (`<GuardInput>::`)
/// path, and every other name the code gives either type (a renaming `use`
/// or a type alias), under which a constructor reference would escape.
#[derive(Default)]
struct ConstructorCollector {
    impl_stack: Vec<String>,
    fn_stack: Vec<String>,
    arm_stack: Vec<BTreeSet<String>>,
    calls: Vec<ConstructorCall>,
    aliases: Vec<String>,
}

/// The name of the last segment of a type path, if `ty` is one.
fn type_path_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for ConstructorCollector {
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        if !attrs_gated(&m.attrs) {
            syn::visit::visit_item_mod(self, m);
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        if attrs_gated(&i.attrs) {
            return;
        }
        self.impl_stack.push(self_type_name(&i.self_ty));
        syn::visit::visit_item_impl(self, i);
        self.impl_stack.pop();
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if attrs_gated(&f.attrs) {
            return;
        }
        self.fn_stack.push(f.sig.ident.to_string());
        syn::visit::visit_item_fn(self, f);
        self.fn_stack.pop();
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if attrs_gated(&f.attrs) {
            return;
        }
        let owner = self.impl_stack.last().cloned().unwrap_or_default();
        self.fn_stack.push(format!("{owner}::{}", f.sig.ident));
        syn::visit::visit_impl_item_fn(self, f);
        self.fn_stack.pop();
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        let mut idents = BTreeSet::new();
        token_idents(quote::ToTokens::to_token_stream(&arm.pat), &mut idents);
        self.arm_stack.push(idents);
        syn::visit::visit_arm(self, arm);
        self.arm_stack.pop();
    }

    // A call's callee is an `ExprPath` too, so this records calls and
    // function values alike.
    fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
        let mut segments: Vec<String> = p
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        // `<GuardInput>::ctor`: the type sits in the qualified self.
        if let Some(qself) = &p.qself
            && qself.position == 0
            && let Some(ty) = type_path_name(&qself.ty)
        {
            segments.insert(0, ty);
        }
        if let [.., ty, ctor] = segments.as_slice()
            && GUARD_INPUT_TYPES.contains(&ty.as_str())
        {
            let function = self
                .fn_stack
                .last()
                .cloned()
                .unwrap_or_else(|| "<no enclosing fn>".to_owned());
            let arms = self.arm_stack.iter().flatten().cloned().collect();
            self.calls.push((function, arms, ty.clone(), ctor.clone()));
        }
        syn::visit::visit_expr_path(self, p);
    }

    fn visit_use_rename(&mut self, r: &'ast syn::UseRename) {
        let name = r.ident.to_string();
        if GUARD_INPUT_TYPES.contains(&name.as_str()) && r.rename != r.ident {
            self.aliases.push(format!("`use … {name} as {}`", r.rename));
        }
        syn::visit::visit_use_rename(self, r);
    }

    fn visit_item_type(&mut self, t: &'ast syn::ItemType) {
        if let Some(name) = type_path_name(&t.ty)
            && GUARD_INPUT_TYPES.contains(&name.as_str())
        {
            self.aliases.push(format!("`type {} = {name}`", t.ident));
        }
        syn::visit::visit_item_type(self, t);
    }
}

fn constructor_calls(file: &syn::File) -> ConstructorCollector {
    let mut collector = ConstructorCollector::default();
    if !attrs_gated(&file.attrs) {
        collector.visit_file(file);
    }
    collector
}

/// The ways the constructor references in `parsed` differ from `table`, one
/// line each: another name for a guard-input type, a reference no row names
/// (a path using another path's constructor, or a new guarded path), and a
/// row no reference matches (the table went stale).
fn constructor_faults(
    parsed: &BTreeMap<String, syn::File>,
    table: &[(&str, &str, Option<&str>, &str, &str)],
) -> Vec<String> {
    let mut faults = Vec::new();
    let mut matched = vec![false; table.len()];
    for (rel, file) in parsed {
        let collected = constructor_calls(file);
        for alias in collected.aliases {
            faults.push(format!(
                "crates/{rel}: {alias} names a guard-input type another way, under which its \
                 constructors escape this check"
            ));
        }
        for (function, arms, ty, ctor) in collected.calls {
            let row = table.iter().position(|(f, func, arm, t, c)| {
                f == rel
                    && *func == function
                    && *t == ty
                    && *c == ctor
                    && arm.is_none_or(|a| arms.contains(a))
            });
            match row {
                Some(i) => matched[i] = true,
                None => faults.push(format!(
                    "crates/{rel}: `{function}` uses `{ty}::{ctor}` under arms {arms:?}, which no \
                     row names"
                )),
            }
        }
    }
    for (row, hit) in table.iter().zip(matched) {
        if !hit {
            faults.push(format!(
                "crates/{}: `{}` does not call `{}::{}` under arm {:?}",
                row.0, row.1, row.3, row.4, row.2
            ));
        }
    }
    faults
}

/// Every production call of a guard-input constructor sits in the function and
/// match arm of the path the constructor is named for, and every guarded
/// path calls its constructor.
#[test]
fn each_guarded_path_builds_its_guard_input_with_its_constructor() -> Result<(), String> {
    let crates_dir = workspace_root()?.join("crates");
    let sources = production_sources(&crates_dir)?;
    let mut parsed = BTreeMap::new();
    parse_naming(
        &sources,
        // Any mention, so a file that names a type only through an alias is
        // parsed and its alias reported.
        &BTreeSet::from(["GuardInput".to_owned()]),
        &PATH_CONSTRUCTORS.iter().map(|row| row.0).collect(),
        &mut parsed,
    )?;
    let faults = constructor_faults(&parsed, PATH_CONSTRUCTORS);
    assert!(
        faults.is_empty(),
        "a guarded path builds its guard input with a constructor its row does not name \
         (spec 07 §7.3.8: each path's constructor fixes the layers that path does not \
         carry):\n{}",
        faults.join("\n")
    );
    Ok(())
}

/// The constructor check fails when a path calls another path's constructor,
/// when an arm calls the other arm's constructor, and when a row's call is
/// gone, whether the reference is a plain path, a qualified `<GuardInput>::`
/// path or a function value, and when a renaming `use` or a type alias gives
/// a guard-input type another name; a comment or string naming a constructor
/// is not a reference.
#[test]
fn constructor_check_rejects_another_paths_constructor() -> syn::Result<()> {
    const TABLE: &[(&str, &str, Option<&str>, &str, &str)] = &[
        (
            "f.rs",
            "prepare_b",
            Some("Unary"),
            "GuardInput",
            "prepare_b_unary",
        ),
        (
            "f.rs",
            "prepare_b",
            Some("Streaming"),
            "GuardInput",
            "prepare_b_stream",
        ),
        (
            "f.rs",
            "open",
            None,
            "GuardInput",
            "same_context_stream_open",
        ),
    ];
    let faults = |src: &str| -> syn::Result<usize> {
        let parsed = BTreeMap::from([("f.rs".to_owned(), syn::parse_file(src)?)]);
        Ok(constructor_faults(&parsed, TABLE).len())
    };
    let good = r#"
        fn prepare_b(c: Charge) {
            match c {
                Charge::Unary => guard::GuardInput::prepare_b_unary(a),
                Charge::Streaming { .. } => GuardInput::prepare_b_stream(a),
            };
        }
        fn open() { let _ = GuardInput::same_context_stream_open(a); }
        // GuardInput::prepare_a
        fn named_only() { let s = "GuardInput::prepare_a"; }
        #[cfg(test)]
        mod tests { fn t() { GuardInput::prepare_a(a); } }
    "#;
    assert_eq!(faults(good)?, 0);
    // A same-context open built with Prepare-B's constructor: one call no row
    // names, and one row with no call.
    let wrong_path = good.replace(
        "GuardInput::same_context_stream_open(a)",
        "GuardInput::prepare_b_stream(a)",
    );
    assert_eq!(faults(&wrong_path)?, 2);
    // The unary arm built with the streaming constructor.
    let wrong_arm = good.replace(
        "Charge::Unary => guard::GuardInput::prepare_b_unary(a)",
        "Charge::Unary => guard::GuardInput::prepare_b_stream(a)",
    );
    assert_eq!(faults(&wrong_arm)?, 2);
    // A response constructor is a different type.
    let wrong_type = good.replace(
        "GuardInput::same_context_stream_open(a)",
        "ResponseGuardInput::same_context_stream_open(a)",
    );
    assert_eq!(faults(&wrong_type)?, 2);
    // A qualified path is a reference like any other: the right constructor
    // matches its row, another path's does not.
    let qualified = good.replace(
        "GuardInput::same_context_stream_open(a)",
        "<GuardInput>::same_context_stream_open(a)",
    );
    assert_eq!(faults(&qualified)?, 0);
    let qualified_wrong = good.replace(
        "GuardInput::same_context_stream_open(a)",
        "<GuardInput>::prepare_b_stream(a)",
    );
    assert_eq!(faults(&qualified_wrong)?, 2);
    // Another path's constructor taken as a function value and called
    // through a local.
    let function_value = good.replace(
        "let _ = GuardInput::same_context_stream_open(a);",
        "let f = GuardInput::prepare_b_stream; let _ = f(a);",
    );
    assert_eq!(faults(&function_value)?, 2);
    // A renaming `use`, and a type alias: the other name is a fault, and the
    // open's row, whose call goes through it, has no reference.
    for other_name in [
        "use scp_protocol::context::outlets::guard::GuardInput as G;",
        "type G = scp_protocol::context::outlets::guard::GuardInput<'static>;",
    ] {
        let aliased = format!(
            "{other_name}\n{}",
            good.replace(
                "GuardInput::same_context_stream_open(a)",
                "G::same_context_stream_open(a)",
            )
        );
        assert_eq!(faults(&aliased)?, 2, "{other_name}");
    }
    // A `use` that keeps the name is no alias.
    let plain_use = format!("use scp_protocol::context::outlets::guard::GuardInput;\n{good}");
    assert_eq!(faults(&plain_use)?, 0);
    Ok(())
}
