//! No public item of a build without tests or the `testing` feature fences a
//! fence, except `run_executable` (spec §17.6, Connections at Process Exit).
//!
//! A fence enters its fenced state only when the process is ending, because a
//! fenced store leaks its connections and their keys stay in memory while the
//! process continues. The test parses `src/lib.rs`, builds the call graph of
//! every function a build without tests compiles, and computes which public
//! functions reach the fence routine `fence_shared`. A function another
//! function calls, names as a value, or calls as a method adds an edge, so the
//! graph over-approximates every call. An `extern "C"` function is reached
//! only through the address the crate registers with the C library, so the
//! traversal enters none: the exit handler fences at exit, which §17.6
//! permits. The test also requires that only `fence_shared` writes a fence's
//! `exiting` flag.

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::Visit;

/// The fence routine.
const ROUTINE: &str = "fence_shared";

/// The one public function that may reach [`ROUTINE`].
const PERMITTED: &str = "run_executable";

/// One function of the crate.
struct Function {
    /// `name` for a free function, `Type::name` for a method.
    key: String,
    /// The function's own name.
    name: String,
    /// Whether code outside the crate can call it.
    public: bool,
    /// Whether it is `extern "C"`.
    extern_c: bool,
    /// Every name the body calls, names as a value, or calls as a method.
    refs: BTreeSet<String>,
    /// Whether the body writes the `exiting` flag.
    writes_exiting: bool,
}

/// Whether `attrs` hold a `cfg` that compiles the item only for tests or the
/// `testing` feature: a predicate that is `test`, `feature = "testing"`, an
/// `any(..)` of only such predicates, or an `all(..)` holding one. Any other
/// predicate can be true in a build without tests, so its item stays in the
/// graph.
fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Meta>()
                .is_ok_and(|meta| test_only_predicate(&meta))
    })
}

/// Whether the `cfg` predicate `meta` holds only in a test or `testing` build.
fn test_only_predicate(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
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
            if list.path.is_ident("any") {
                !nested.is_empty() && nested.iter().all(test_only_predicate)
            } else if list.path.is_ident("all") {
                nested.iter().any(test_only_predicate)
            } else {
                false
            }
        }
    }
}

/// Whether `expr` reads a field named `exiting`.
fn names_exiting(expr: &syn::Expr) -> bool {
    struct Find(bool);
    impl<'ast> Visit<'ast> for Find {
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if matches!(&node.member, syn::Member::Named(m) if m == "exiting") {
                self.0 = true;
            }
            syn::visit::visit_expr_field(self, node);
        }
    }
    let mut find = Find(false);
    find.visit_expr(expr);
    find.0
}

/// Collects the references of one body.
#[derive(Default)]
struct Body {
    refs: BTreeSet<String>,
    writes_exiting: bool,
    /// Locals whose initializer names an `exiting` field.
    exiting_aliases: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Body {
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(last) = node.path.segments.last() {
            self.refs.insert(last.ident.to_string());
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.refs.insert(node.method.to_string());
        // Any method but `load` on the flag, or on a local bound to it, can
        // write it.
        let on_flag = match &*node.receiver {
            syn::Expr::Field(field) => {
                matches!(&field.member, syn::Member::Named(m) if m == "exiting")
            }
            syn::Expr::Path(path) => path
                .path
                .get_ident()
                .is_some_and(|ident| self.exiting_aliases.contains(&ident.to_string())),
            _ => false,
        };
        if on_flag && node.method != "load" {
            self.writes_exiting = true;
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // A macro's arguments are tokens syn does not parse, so every
        // identifier in them counts as a reference.
        fn idents(tokens: proc_macro2::TokenStream, out: &mut BTreeSet<String>) {
            for tt in tokens {
                match tt {
                    proc_macro2::TokenTree::Ident(i) => {
                        out.insert(i.to_string());
                    }
                    proc_macro2::TokenTree::Group(g) => idents(g.stream(), out),
                    _ => {}
                }
            }
        }
        idents(node.tokens.clone(), &mut self.refs);
    }

    fn visit_item(&mut self, node: &'ast syn::Item) {
        // A nested item is collected as its own function, not as this body.
        let _ = node;
    }

    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        // A test-only statement block contributes nothing.
        if let syn::Expr::Block(b) = node
            && test_only(&b.attrs)
        {
            return;
        }
        syn::visit::visit_expr(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init
            && names_exiting(&init.expr)
        {
            let mut idents = Vec::new();
            pattern_idents(&node.pat, &mut idents);
            self.exiting_aliases.extend(idents);
        }
        syn::visit::visit_local(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        let attrs = match node {
            syn::Stmt::Local(l) => &l.attrs,
            syn::Stmt::Expr(syn::Expr::Call(c), _) => &c.attrs,
            syn::Stmt::Expr(syn::Expr::MethodCall(c), _) => &c.attrs,
            syn::Stmt::Macro(m) => &m.attrs,
            _ => {
                syn::visit::visit_stmt(self, node);
                return;
            }
        };
        if !test_only(attrs) {
            syn::visit::visit_stmt(self, node);
        }
    }
}

/// The names a pattern binds.
fn pattern_idents(pat: &syn::Pat, out: &mut Vec<String>) {
    match pat {
        syn::Pat::Ident(p) => out.push(p.ident.to_string()),
        syn::Pat::Type(p) => pattern_idents(&p.pat, out),
        syn::Pat::Reference(p) => pattern_idents(&p.pat, out),
        syn::Pat::Tuple(p) => p.elems.iter().for_each(|e| pattern_idents(e, out)),
        _ => {}
    }
}

fn body_refs(block: &syn::Block) -> Body {
    let mut body = Body::default();
    body.visit_block(block);
    body
}

const fn is_pub(vis: &syn::Visibility) -> bool {
    matches!(vis, syn::Visibility::Public(_))
}

const fn extern_c(sig: &syn::Signature) -> bool {
    sig.abi.is_some()
}

fn collect(items: &[syn::Item], module_public: bool, out: &mut Vec<Function>) {
    for item in items {
        match item {
            syn::Item::Fn(f) if !test_only(&f.attrs) => {
                let body = body_refs(&f.block);
                out.push(Function {
                    key: f.sig.ident.to_string(),
                    name: f.sig.ident.to_string(),
                    public: module_public && is_pub(&f.vis),
                    extern_c: extern_c(&f.sig),
                    refs: body.refs,
                    writes_exiting: body.writes_exiting,
                });
                // Functions declared inside the body.
                let nested: Vec<syn::Item> = f
                    .block
                    .stmts
                    .iter()
                    .filter_map(|s| match s {
                        syn::Stmt::Item(i) => Some(i.clone()),
                        _ => None,
                    })
                    .collect();
                collect(&nested, false, out);
            }
            syn::Item::Impl(imp) if !test_only(&imp.attrs) => {
                let ty = match &*imp.self_ty {
                    syn::Type::Path(p) => p
                        .path
                        .segments
                        .last()
                        .map_or_else(String::new, |s| s.ident.to_string()),
                    _ => String::from("?"),
                };
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(m) = ii
                        && !test_only(&m.attrs)
                    {
                        let body = body_refs(&m.block);
                        out.push(Function {
                            key: format!("{ty}::{}", m.sig.ident),
                            name: m.sig.ident.to_string(),
                            // A trait impl's method is callable wherever the
                            // type is; an inherent method needs `pub`.
                            public: module_public && (imp.trait_.is_some() || is_pub(&m.vis)),
                            extern_c: extern_c(&m.sig),
                            refs: body.refs,
                            writes_exiting: body.writes_exiting,
                        });
                    }
                }
            }
            syn::Item::Mod(m) if !test_only(&m.attrs) => {
                if let Some((_, items)) = &m.content {
                    collect(items, module_public && is_pub(&m.vis), out);
                }
            }
            _ => {}
        }
    }
}

/// The public functions of `source` that reach [`ROUTINE`], and the
/// functions that write the `exiting` flag.
fn analyze(source: &str) -> syn::Result<(BTreeSet<String>, BTreeSet<String>)> {
    let file = syn::parse_file(source)?;
    let mut functions = Vec::new();
    collect(&file.items, true, &mut functions);
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, f) in functions.iter().enumerate() {
        by_name.entry(f.name.as_str()).or_default().push(i);
    }
    let reaches = |start: usize| -> bool {
        let mut seen = BTreeSet::new();
        let mut stack = vec![start];
        while let Some(i) = stack.pop() {
            if !seen.insert(i) {
                continue;
            }
            let f = &functions[i];
            if f.name == ROUTINE {
                return true;
            }
            for r in &f.refs {
                for &j in by_name.get(r.as_str()).into_iter().flatten() {
                    if !functions[j].extern_c {
                        stack.push(j);
                    }
                }
            }
        }
        false
    };
    let fencing = functions
        .iter()
        .enumerate()
        .filter(|(i, f)| f.public && f.name != ROUTINE && reaches(*i))
        .map(|(_, f)| f.key.clone())
        .collect();
    let writers = functions
        .iter()
        .filter(|f| f.writes_exiting)
        .map(|f| f.key.clone())
        .collect();
    Ok((fencing, writers))
}

const LIB: &str = include_str!("../src/lib.rs");

#[test]
fn no_public_item_but_run_executable_fences() -> syn::Result<()> {
    let (fencing, writers) = analyze(LIB)?;
    assert_eq!(
        fencing,
        BTreeSet::from([PERMITTED.to_owned()]),
        "the public functions that reach {ROUTINE}"
    );
    assert_eq!(
        writers,
        BTreeSet::from([ROUTINE.to_owned()]),
        "the functions that write a fence's exiting flag"
    );
    Ok(())
}

/// A public function that fences at the end of a scope, the shape a
/// scope-end fence took before, is reported.
#[test]
fn a_public_scope_end_fence_is_reported() -> syn::Result<()> {
    let planted = format!(
        "{LIB}\npub async fn fence_at_scope_end(fence: ConnectionFence) {{ \
         let shared = Arc::clone(&fence.shared); fence_or_terminate(&shared); }}\n"
    );
    let (fencing, _) = analyze(&planted)?;
    assert!(fencing.contains("fence_at_scope_end"), "{fencing:?}");
    Ok(())
}

/// A public method that sets the flag itself is reported twice: as a writer
/// of the flag, and, when it calls the routine, as a fencing item.
#[test]
fn a_public_method_that_sets_the_flag_is_reported() -> syn::Result<()> {
    let planted = format!(
        "{LIB}\nimpl ConnectionFence {{ pub fn shut(&self) {{ \
         self.shared.exiting.store(true, Ordering::SeqCst); }} }}\n"
    );
    let (_, writers) = analyze(&planted)?;
    assert!(writers.contains("ConnectionFence::shut"), "{writers:?}");
    Ok(())
}

/// The testing item stays out of the graph only while its `cfg` gates it.
#[test]
fn an_ungated_testing_item_is_reported() -> syn::Result<()> {
    let ungated = LIB.replace(
        "#[cfg(any(test, feature = \"testing\"))]\npub fn fence_for_testing",
        "pub fn fence_for_testing",
    );
    assert_ne!(
        ungated, LIB,
        "the testing item's cfg is where the test expects it"
    );
    let (fencing, _) = analyze(&ungated)?;
    assert!(fencing.contains("fence_for_testing"), "{fencing:?}");
    Ok(())
}

/// A public fencing function under a `cfg` that is also true in a build
/// without tests stays in the graph.
#[test]
fn a_fencing_function_under_a_production_cfg_is_reported() -> syn::Result<()> {
    for cfg in [
        "any(test, unix)",
        "feature = \"latest\"",
        "all(unix, not(test))",
    ] {
        let planted = format!(
            "{LIB}\n#[cfg({cfg})]\npub fn fence_now(fence: &ConnectionFence) {{ \
             let _ = fence_shared(&fence.shared); }}\n"
        );
        let (fencing, _) = analyze(&planted)?;
        assert!(fencing.contains("fence_now"), "cfg({cfg}): {fencing:?}");
    }
    for cfg in [
        "test",
        "feature = \"testing\"",
        "any(test, feature = \"testing\")",
        "all(test, unix)",
    ] {
        let planted = format!(
            "{LIB}\n#[cfg({cfg})]\npub fn fence_now(fence: &ConnectionFence) {{ \
             let _ = fence_shared(&fence.shared); }}\n"
        );
        let (fencing, _) = analyze(&planted)?;
        assert!(!fencing.contains("fence_now"), "cfg({cfg}): {fencing:?}");
    }
    Ok(())
}

/// A method that writes the flag through a local bound to it is reported as
/// a writer.
#[test]
fn a_write_through_a_local_reference_is_reported() -> syn::Result<()> {
    let planted = format!(
        "{LIB}\nimpl ConnectionFence {{ pub fn shut(&self) {{ \
         let flag = &self.shared.exiting; flag.store(true, Ordering::SeqCst); }} }}\n"
    );
    let (_, writers) = analyze(&planted)?;
    assert!(writers.contains("ConnectionFence::shut"), "{writers:?}");
    Ok(())
}
