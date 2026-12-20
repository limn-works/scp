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
//! permits.
//!
//! The test also holds the fence's `exiting` flag to its type in
//! `src/exit_flag.rs`: the type's field is private, its module is private and
//! defines exactly a read and one writer, and the writer's name appears in
//! exactly one call in the crate, in `fence_shared`, in any call syntax. The
//! compiler then refuses every other write, whether through a parameter, a
//! local, or a fully qualified call.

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

/// Collects the references of one body.
#[derive(Default)]
struct Body {
    refs: BTreeSet<String>,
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

/// The public functions of `source` that reach [`ROUTINE`].
fn analyze(source: &str) -> syn::Result<BTreeSet<String>> {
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
    Ok(functions
        .iter()
        .enumerate()
        .filter(|(i, f)| f.public && f.name != ROUTINE && reaches(*i))
        .map(|(_, f)| f.key.clone())
        .collect())
}

const LIB: &str = include_str!("../src/lib.rs");

#[test]
fn no_public_item_but_run_executable_fences() -> syn::Result<()> {
    let fencing = analyze(LIB)?;
    assert_eq!(
        fencing,
        BTreeSet::from([PERMITTED.to_owned()]),
        "the public functions that reach {ROUTINE}"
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
    let fencing = analyze(&planted)?;
    assert!(fencing.contains("fence_at_scope_end"), "{fencing:?}");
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
    let fencing = analyze(&ungated)?;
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
        let fencing = analyze(&planted)?;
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
        let fencing = analyze(&planted)?;
        assert!(!fencing.contains("fence_now"), "cfg({cfg}): {fencing:?}");
    }
    Ok(())
}

const FLAG: &str = include_str!("../src/exit_flag.rs");

/// The private module that owns the flag's type.
const FLAG_MODULE: &str = "exit_flag";

/// The flag's type.
const FLAG_TYPE: &str = "ExitFlag";

/// The flag's read.
const READ: &str = "is_set";

/// The flag's one writer.
const WRITER: &str = "raise_exiting";

/// Checks that `lib` declares [`FLAG_MODULE`] as a private out-of-line
/// module, and that `flag`, the module's source, defines [`FLAG_TYPE`] with
/// private fields, derives nothing but `Default`, and gives it exactly the
/// methods [`READ`] and [`WRITER`] and no other item but `use`.
fn flag_module_shape(lib: &str, flag: &str) -> Result<(), String> {
    let lib = syn::parse_file(lib).map_err(|e| format!("src/lib.rs: {e}"))?;
    let decls: Vec<&syn::ItemMod> = lib
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Mod(m) if m.ident == FLAG_MODULE => Some(m),
            _ => None,
        })
        .collect();
    match decls.as_slice() {
        [m] if matches!(m.vis, syn::Visibility::Inherited) && m.content.is_none() => {}
        _ => {
            return Err(format!(
                "src/lib.rs must declare `mod {FLAG_MODULE};` once, private and out of line"
            ));
        }
    }
    let file = syn::parse_file(flag).map_err(|e| format!("src/{FLAG_MODULE}.rs: {e}"))?;
    let mut types = 0;
    let mut methods = BTreeSet::new();
    for item in &file.items {
        match item {
            syn::Item::Use(_) => {}
            syn::Item::Struct(st) if st.ident == FLAG_TYPE => {
                types += 1;
                if st
                    .fields
                    .iter()
                    .any(|f| !matches!(f.vis, syn::Visibility::Inherited))
                {
                    return Err(format!(
                        "a field of {FLAG_TYPE} is visible outside its module"
                    ));
                }
                for attr in st.attrs.iter().filter(|a| a.path().is_ident("derive")) {
                    let derived = attr
                        .parse_args_with(
                            syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
                        )
                        .map_err(|e| format!("{FLAG_TYPE} derive: {e}"))?;
                    if derived.iter().any(|p| !p.is_ident("Default")) {
                        return Err(format!("{FLAG_TYPE} derives a trait other than Default"));
                    }
                }
            }
            syn::Item::Impl(imp)
                if imp.trait_.is_none()
                    && matches!(&*imp.self_ty, syn::Type::Path(p) if p.path.is_ident(FLAG_TYPE)) =>
            {
                for ii in &imp.items {
                    match ii {
                        syn::ImplItem::Fn(m) => {
                            methods.insert(m.sig.ident.to_string());
                        }
                        _ => {
                            return Err(format!(
                                "an impl of {FLAG_TYPE} holds an item other than a method"
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(format!(
                    "src/{FLAG_MODULE}.rs holds an item other than `use`, {FLAG_TYPE} and its inherent impl"
                ));
            }
        }
    }
    if types != 1 {
        return Err(format!("src/{FLAG_MODULE}.rs must define {FLAG_TYPE} once"));
    }
    let expected = BTreeSet::from([READ.to_owned(), WRITER.to_owned()]);
    if methods != expected {
        return Err(format!(
            "{FLAG_TYPE}'s methods are {methods:?}, not {expected:?}"
        ));
    }
    Ok(())
}

/// Records every function in which [`WRITER`] is named as a method call, as
/// a path (a call or a value), or inside a macro's arguments.
#[derive(Default)]
struct WriterUses {
    enclosing: Vec<String>,
    uses: Vec<String>,
}

impl WriterUses {
    fn record(&mut self) {
        self.uses.push(
            self.enclosing
                .last()
                .cloned()
                .unwrap_or_else(|| String::from("<outside a function>")),
        );
    }
}

impl<'ast> Visit<'ast> for WriterUses {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.enclosing.push(node.sig.ident.to_string());
        syn::visit::visit_item_fn(self, node);
        self.enclosing.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.enclosing.push(node.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, node);
        self.enclosing.pop();
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if node.method == WRITER {
            self.record();
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if node.path.segments.last().is_some_and(|s| s.ident == WRITER) {
            self.record();
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        for _ in 0..writer_idents(node.tokens.clone()) {
            self.record();
        }
        syn::visit::visit_macro(self, node);
    }
}

/// How many identifier tokens in `tokens` are [`WRITER`].
fn writer_idents(tokens: proc_macro2::TokenStream) -> usize {
    tokens
        .into_iter()
        .map(|tt| match tt {
            proc_macro2::TokenTree::Ident(i) => usize::from(i == WRITER),
            proc_macro2::TokenTree::Group(g) => writer_idents(g.stream()),
            _ => 0,
        })
        .sum()
}

/// The functions that use [`WRITER`] across `sources`, the crate's files.
/// Fails when an identifier token names [`WRITER`] in a place the walk does
/// not read, so no form of use goes uncounted.
fn writer_uses(sources: &[&str]) -> Result<Vec<String>, String> {
    let mut walk = WriterUses::default();
    let mut tokens = 0;
    for source in sources {
        let file = syn::parse_file(source).map_err(|e| e.to_string())?;
        walk.visit_file(&file);
        tokens += writer_idents(
            source
                .parse::<proc_macro2::TokenStream>()
                .map_err(|e| e.to_string())?,
        );
    }
    // The definition is the one token the walk does not record.
    if tokens != walk.uses.len() + 1 {
        return Err(format!(
            "{tokens} tokens name {WRITER}, but the walk read {} uses and one definition",
            walk.uses.len()
        ));
    }
    Ok(walk.uses)
}

#[test]
fn only_the_fence_routine_raises_the_exiting_flag() -> Result<(), String> {
    flag_module_shape(LIB, FLAG)?;
    assert_eq!(
        writer_uses(&[LIB, FLAG])?,
        vec![ROUTINE.to_owned()],
        "the functions that call {WRITER}"
    );
    Ok(())
}

/// A second caller of the writer is reported in each call syntax.
#[test]
fn a_second_caller_of_the_writer_is_reported() -> Result<(), String> {
    for body in [
        "s.exiting.raise_exiting();",
        "ExitFlag::raise_exiting(&s.exiting);",
        "crate::exit_flag::ExitFlag::raise_exiting(&s.exiting);",
        "let raise = ExitFlag::raise_exiting; raise(&s.exiting);",
        "[&s.exiting].into_iter().for_each(ExitFlag::raise_exiting);",
        "debug_assert!({ s.exiting.raise_exiting(); true });",
    ] {
        let planted = format!("{LIB}\nfn shut(s: &PoolShared) {{ {body} }}\n");
        let uses = writer_uses(&[&planted, FLAG])?;
        assert!(uses.contains(&"shut".to_owned()), "{body}: {uses:?}");
    }
    Ok(())
}

/// The flag module keeps exactly its read and its writer, private fields and
/// a private declaration.
#[test]
fn a_wider_flag_module_is_reported() {
    let lower = FLAG.replace(
        "    pub fn raise_exiting(&self) {",
        "    pub fn lower(&self) {\n        self.0.store(false, Ordering::SeqCst);\n    }\n\n    pub fn raise_exiting(&self) {",
    );
    let public_field = FLAG.replace(
        "struct ExitFlag(AtomicBool);",
        "struct ExitFlag(pub AtomicBool);",
    );
    let public_module = LIB.replace("\nmod exit_flag;\n", "\npub mod exit_flag;\n");
    for (what, lib, flag) in [
        ("a third method", LIB, lower.as_str()),
        ("a crate-visible field", LIB, public_field.as_str()),
        ("a public module", public_module.as_str(), FLAG),
    ] {
        assert!(
            lib != LIB || flag != FLAG,
            "{what}: the planted text did not change the source"
        );
        assert!(flag_module_shape(lib, flag).is_err(), "{what} passed");
    }
}
