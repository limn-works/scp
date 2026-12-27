//! Two gates over the implementations of SCP's production-capability traits,
//! in every crate a shipped artifact links.
//!
//! **The detector** (G1 step 3) fails on a method of a registered trait's impl
//! that a production build compiles, when the method reads nothing and still
//! reports success. Spec `17-persistence-and-storage.md` §17.17.2
//! SCP-CAPSEL-8010 calls such an arm a security nullifier ("it keeps
//! answering, and its answer no longer carries the guarantee"), and
//! SCP-CAPSEL-8012 forbids one in a shipped artifact.
//!
//! **The inventory ratchet** (G1 step 4) fails when the set of impls of the
//! registered traits, the registry itself, or one of the three lists that admit
//! code to a shipped path differs from `ratchet/capability-impl-inventory.json`.
//! A fake that reads a parameter and discards it evades the detector; it still
//! adds an impl, and the ratchet sees the impl exist.
//!
//! # Which traits count
//!
//! A trait is registered when it is the interface of a provider capability in
//! the words of §17.17 ("any pluggable dependency the system resolves to a
//! concrete implementation at construction time"), or a slot of a validation
//! pipeline whose answer is one of the properties SCP-CAPSEL-8010 names
//! (authenticity, reachability, freshness, revocation, attestation,
//! confidentiality). A human decides membership by reading the trait and the
//! constructor that accepts it, and records it in [`CAPABILITY_TRAITS`]. The
//! gate never computes membership: deciding that a construction boundary
//! accepts a trait is use-site name resolution, which
//! `.docs/lessons/ast-gate-checks-definition-not-name-resolution.md` rule 3
//! forbids a gate to attempt. An impl's trait is matched by the last segment of
//! the path written in `impl Trait for Type`, so every same-named trait falls in
//! and the set can only grow.
//!
//! # The detector's criterion
//!
//! A method is a security nullifier when all three conjuncts hold:
//!
//! 1. it takes `self` in some form and reads neither `self` nor `Self` outside
//!    the receiver, so it consults no backing resource;
//! 2. it reads none of its non-receiver parameters, and its body is inert:
//!    every statement and expression comes from the closed whitelist in
//!    [`expr_is_inert`] (literals, paths, aggregates of those, and the
//!    argument-transparent constructors `Ok`, `Err`, `Some`, `default`, `new`
//!    and `pin`), so drawing from `OsRng`, awaiting a future, invoking a macro
//!    with tokens, or calling anything else counts as consulting something;
//! 3. its return type is fallible, every value it can produce constructs
//!    `Ok(..)`, nothing in it constructs `Err(..)`, it has no `?`, and no `Ok`
//!    payload is `None`.
//!
//! `Ok(None)` is the protocol-supported absent state and `Err(..)` fails closed;
//! ADR-062 §Decision 5 rules `NoOpRelayQuerier::query` honest on that ground.
//! No identifier name and no return-value spelling decides anything:
//! `Ok(Default::default())`, a value bound to a local first, `async { Ok(()) }`
//! and `Box::pin(async move { Ok(()) })` all reduce to the same structure.
//!
//! **The boundary the detector does not cross.** It reads one method body at a
//! time. A method that delegates its fabrication to a helper, `Ok(fabricate())`,
//! performs a call, so its body is not inert and it passes. The ratchet below
//! sees that impl exist; the failure-path tests see what it returns.
//!
//! # Production build
//!
//! An item is out of a production build only when its `cfg` predicate is false
//! under every assignment that binds `test` and `feature = "testing"` to false,
//! with every other atom free ([`cfg_satisfiable`]). Binding the other atoms to
//! true instead reads `#[cfg(not(target_arch = "wasm32"))]` as gated and skips
//! an impl every non-wasm build compiles. A second evaluation with
//! `feature = "testing"` true separates `testing`-gated impls, which the
//! shipped-feature-graph gate proves absent from every shipped artifact, from
//! impls only `cfg(test)` compiles, which no build outside a crate's own tests
//! can contain and which neither gate records. Gating propagates from a `mod`
//! declaration to its file and from an inline `mod`, `fn` or `const` to the
//! items inside it.
//!
//! # Scope
//!
//! The walk starts at the root of every library and binary target of every
//! crate that `scripts/check-shipped-feature-graph.sh --print-permitted-crates`
//! prints, mapping each name to its targets through `cargo metadata`, and
//! follows `mod` declarations, honouring `#[path]`. That gate proves the list
//! equals what shipped artifacts reach, so a crate added to a shipped graph
//! widens both gates here with no edit. A `mod` declaration the walk cannot
//! resolve fails the scan rather than dropping the subtree. An impl a macro
//! expands to is not seen, because `syn` does not expand macros.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use syn::ext::IdentExt;

// ===========================================================================
// The registry
// ===========================================================================

/// One provider capability and the trait names that express it.
struct CapabilityTraits {
    /// The capability, as §17.17 or the validation pipeline names it.
    capability: &'static str,
    /// Trait names, matched on the last path segment of the implemented trait.
    traits: &'static [&'static str],
}

/// The production-capability traits. Membership is a human decision recorded
/// here; the module docs state the criterion. `NonceTracker` is not
/// registered yet: spec 07 §7.2.1 step 9 requires nonce tracking at every
/// gate call, while the broadcast-subscribe and saga-rebind paths construct a
/// tracker that checks nothing for re-presented grants, and that contradiction
/// is settled before the trait joins this list.
const CAPABILITY_TRAITS: &[CapabilityTraits] = &[
    CapabilityTraits {
        capability: "client storage (§17.6)",
        traits: &["Storage", "EncryptedStorage", "StorageProvider"],
    },
    CapabilityTraits {
        capability: "relay blob storage (§17.7)",
        traits: &["BlobStorage", "ColdTierProvider"],
    },
    CapabilityTraits {
        capability: "identity resolution (§3.10)",
        traits: &[
            "DidResolver",
            "DhtClient",
            "SequenceStore",
            "RelayPublisher",
            "DidPublisher",
            "DidMethod",
            "IdentityBackend",
            "HealingPublisher",
            "ActiveKeyResolver",
            "PublicRecordStore",
        ],
    },
    CapabilityTraits {
        capability: "relay querier (§3.10.2)",
        traits: &["MultiRelayQuerier"],
    },
    CapabilityTraits {
        capability: "key custody (§17.8)",
        traits: &[
            "KeyCustody",
            "PreRotationCustody",
            "NextSetCustody",
            "KeyCustodyProvider",
            "KeyEventSigner",
            "KeyAgreementCustody",
            "WrappingCustody",
            "CustodyRecordStore",
            "RecoveryBackend",
            "RecoveryHandleStore",
            "RecoveryEventStore",
            "RecoveryRecordStore",
            "CredentialBlobProvider",
            "CredentialBlobHost",
        ],
    },
    CapabilityTraits {
        capability: "device attestation",
        traits: &["DeviceAttestation", "DeviceAttestationProvider"],
    },
    CapabilityTraits {
        capability: "push (§17.17.5)",
        traits: &[
            "PushSignatureVerifier",
            "Push",
            "PushProvider",
            "PushRelayPublisher",
        ],
    },
    CapabilityTraits {
        capability: "retained capability state",
        traits: &[
            "ContextPersistence",
            "SagaJournal",
            "EventLogPersistence",
            "RelayPersistence",
            "RelayContactStore",
            "OpenMlsStorageAdapter",
            "TrustProtocolRepository",
            "AdapterCredentialStore",
        ],
    },
    CapabilityTraits {
        capability: "UCAN validation slots (spec 07 §7.2.1)",
        traits: &[
            "RevocationChecker",
            "AttestationRevocationChecker",
            "ProofResolver",
        ],
    },
    CapabilityTraits {
        capability: "other construction-time providers",
        traits: &["TlsProvider", "PaymentAdapter", "PaymentVerifier"],
    },
];

/// Registered traits with no impl a production build compiles. Each is either
/// a foreign-implemented callback interface (the SDK consumer writes the impl
/// in Swift, Kotlin or TypeScript) or a capability whose only arm is
/// `testing`-gated. A name leaving this list, or a registered name with no
/// production impl that is not on it, fails `registry_resolves_in_the_scanned_tree`.
const TRAITS_WITHOUT_PRODUCTION_IMPLS: &[&str] = &[
    "CredentialBlobProvider",
    "DeviceAttestation",
    "DeviceAttestationProvider",
    "KeyCustodyProvider",
    "PaymentAdapter",
    "PreRotationCustody",
    "Push",
    "PushProvider",
];

/// Every registered trait name.
fn registered_trait_names() -> BTreeSet<String> {
    CAPABILITY_TRAITS
        .iter()
        .flat_map(|c| c.traits.iter().map(|t| (*t).to_owned()))
        .collect()
}

/// The capability a registered trait expresses, for a failure message.
fn capability_of(trait_name: &str) -> &'static str {
    CAPABILITY_TRAITS
        .iter()
        .find(|c| c.traits.contains(&trait_name))
        .map_or("unregistered", |c| c.capability)
}

// ===========================================================================
// Conjuncts 1 and 2: does the method read anything?
// ===========================================================================

/// Finds a reference to any identifier in a target set, including inside
/// macro token streams, which `syn::visit` does not parse. A method whose only
/// read of `self` sits inside `format!("{}", self.name)` would otherwise look
/// constant. A macro that builds an identifier from sub-tokens evades it.
struct IdentUseScanner<'a> {
    targets: &'a HashSet<String>,
    found: bool,
}

impl syn::visit::Visit<'_> for IdentUseScanner<'_> {
    fn visit_ident(&mut self, ident: &syn::Ident) {
        if self.targets.contains(&ident.to_string()) {
            self.found = true;
        }
    }

    fn visit_macro(&mut self, m: &syn::Macro) {
        if tokens_use_ident(m.tokens.clone(), self.targets) {
            self.found = true;
        }
        syn::visit::visit_macro(self, m);
    }
}

/// Searches a token stream, recursively, for any identifier in `targets`.
fn tokens_use_ident(stream: proc_macro2::TokenStream, targets: &HashSet<String>) -> bool {
    stream.into_iter().any(|tree| match tree {
        proc_macro2::TokenTree::Ident(ident) => targets.contains(&ident.to_string()),
        proc_macro2::TokenTree::Group(group) => tokens_use_ident(group.stream(), targets),
        _ => false,
    })
}

/// Reports whether the method names any identifier in `targets` in its body,
/// its generics, its return type, or the types of its non-receiver inputs.
fn method_reads_any(method: &syn::ImplItemFn, targets: &HashSet<String>) -> bool {
    let mut scanner = IdentUseScanner {
        targets,
        found: false,
    };
    syn::visit::Visit::visit_block(&mut scanner, &method.block);
    syn::visit::Visit::visit_generics(&mut scanner, &method.sig.generics);
    syn::visit::Visit::visit_return_type(&mut scanner, &method.sig.output);
    for input in &method.sig.inputs {
        if let syn::FnArg::Typed(pat_type) = input {
            syn::visit::Visit::visit_type(&mut scanner, &pat_type.ty);
        }
    }
    scanner.found
}

/// Conjunct 1: the method takes `self` and reads neither `self` nor `Self`.
fn conjunct_ignores_self(method: &syn::ImplItemFn) -> bool {
    let has_receiver = matches!(method.sig.inputs.first(), Some(syn::FnArg::Receiver(_)));
    let targets: HashSet<String> = ["self", "Self"].iter().map(|s| (*s).to_owned()).collect();
    has_receiver && !method_reads_any(method, &targets)
}

/// Collects every identifier a pattern binds.
fn pattern_bindings(pat: &syn::Pat, out: &mut HashSet<String>) {
    struct BindingScanner<'a>(&'a mut HashSet<String>);
    impl syn::visit::Visit<'_> for BindingScanner<'_> {
        fn visit_pat_ident(&mut self, pat_ident: &syn::PatIdent) {
            self.0.insert(pat_ident.ident.to_string());
            syn::visit::visit_pat_ident(self, pat_ident);
        }
    }
    syn::visit::Visit::visit_pat(&mut BindingScanner(out), pat);
}

/// Conjunct 2: the method reads none of its non-receiver parameters, and its
/// body is inert. An underscore-prefixed binding is the compiler-sanctioned
/// spelling of "not read", so it contributes nothing to search for.
fn conjunct_ignores_parameters(method: &syn::ImplItemFn) -> bool {
    let mut bindings = HashSet::new();
    for input in &method.sig.inputs {
        if let syn::FnArg::Typed(pat_type) = input {
            pattern_bindings(&pat_type.pat, &mut bindings);
        }
    }
    bindings.retain(|b| !b.starts_with('_'));
    let mut scanner = IdentUseScanner {
        targets: &bindings,
        found: false,
    };
    syn::visit::Visit::visit_block(&mut scanner, &method.block);
    !scanner.found && block_is_inert(&method.block)
}

/// Reports whether a block manufactures its value without consulting anything.
fn block_is_inert(block: &syn::Block) -> bool {
    block.stmts.iter().all(|stmt| match stmt {
        // `let x = <inert>;` binds a constant; `let … else` is a fallible
        // destructure, so it is an operation.
        syn::Stmt::Local(local) => local
            .init
            .as_ref()
            .is_some_and(|init| init.diverge.is_none() && expr_is_inert(&init.expr)),
        syn::Stmt::Expr(expr, _) => expr_is_inert(expr),
        // A nested item or a statement macro is not a constant-making form.
        syn::Stmt::Item(_) | syn::Stmt::Macro(_) => false,
    })
}

/// Reports whether an expression can produce a value without consulting
/// `self`, a parameter, or an ambient source (a random-number generator, a
/// clock, the filesystem, an awaited future).
///
/// **A positive whitelist, closed by construction.** It names the forms that
/// manufacture a constant and rejects every other form, including every
/// method call, every `.await`, every macro carrying tokens, and every call
/// whose callee's last segment is not one of the six argument-transparent
/// constructors. Their arguments must be inert too, so
/// `Zeroizing::new(OsRng.gen())` is not inert although `new` is permitted.
fn expr_is_inert(expr: &syn::Expr) -> bool {
    const TRANSPARENT_CONSTRUCTORS: &[&str] = &["Ok", "Err", "Some", "default", "new", "pin"];

    match expr {
        syn::Expr::Lit(_) | syn::Expr::Path(_) => true,
        syn::Expr::Tuple(t) => t.elems.iter().all(expr_is_inert),
        syn::Expr::Array(a) => a.elems.iter().all(expr_is_inert),
        syn::Expr::Repeat(r) => expr_is_inert(&r.expr) && expr_is_inert(&r.len),
        syn::Expr::Struct(s) => {
            s.fields.iter().all(|f| expr_is_inert(&f.expr))
                && s.rest.as_deref().is_none_or(expr_is_inert)
        }
        syn::Expr::Reference(r) => expr_is_inert(&r.expr),
        syn::Expr::Cast(c) => expr_is_inert(&c.expr),
        syn::Expr::Paren(p) => expr_is_inert(&p.expr),
        syn::Expr::Group(g) => expr_is_inert(&g.expr),
        syn::Expr::Block(b) => block_is_inert(&b.block),
        syn::Expr::Async(a) => block_is_inert(&a.block),
        syn::Expr::Unsafe(u) => block_is_inert(&u.block),
        syn::Expr::Return(r) => r.expr.as_deref().is_none_or(expr_is_inert),
        syn::Expr::Unary(u) => expr_is_inert(&u.expr),
        syn::Expr::Binary(b) => expr_is_inert(&b.left) && expr_is_inert(&b.right),
        syn::Expr::Field(f) => expr_is_inert(&f.base),
        syn::Expr::Index(i) => expr_is_inert(&i.expr) && expr_is_inert(&i.index),
        syn::Expr::If(if_expr) => {
            expr_is_inert(&if_expr.cond)
                && block_is_inert(&if_expr.then_branch)
                && if_expr
                    .else_branch
                    .as_ref()
                    .is_none_or(|(_, e)| expr_is_inert(e))
        }
        syn::Expr::Match(m) => {
            expr_is_inert(&m.expr) && m.arms.iter().all(|arm| expr_is_inert(&arm.body))
        }
        syn::Expr::Call(call) => {
            let syn::Expr::Path(path_expr) = call.func.as_ref() else {
                return false;
            };
            path_expr.path.segments.last().is_some_and(|last| {
                TRANSPARENT_CONSTRUCTORS.contains(&last.ident.to_string().as_str())
            }) && call.args.iter().all(expr_is_inert)
        }
        // `vec![]` expands to an empty container; a macro with tokens can
        // expand to anything.
        syn::Expr::Macro(m) => m.mac.tokens.is_empty(),
        _ => false,
    }
}

// ===========================================================================
// Conjunct 3: does every value the method produces assert success?
// ===========================================================================

/// Reports whether a type mentions `Result`, looking through
/// `impl Future<Output = …>`, `dyn Future<Output = …>`, `Pin<Box<…>>`,
/// `BoxFuture<'_, …>`, references and parentheses.
fn type_mentions_result(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Path(type_path) => type_path.path.segments.last().is_some_and(|last| {
            last.ident == "Result" || generic_arguments_mention_result(&last.arguments)
        }),
        syn::Type::ImplTrait(it) => it.bounds.iter().any(bound_mentions_result),
        syn::Type::TraitObject(to) => to.bounds.iter().any(bound_mentions_result),
        syn::Type::Reference(r) => type_mentions_result(&r.elem),
        syn::Type::Paren(p) => type_mentions_result(&p.elem),
        syn::Type::Group(g) => type_mentions_result(&g.elem),
        _ => false,
    }
}

fn bound_mentions_result(bound: &syn::TypeParamBound) -> bool {
    match bound {
        syn::TypeParamBound::Trait(t) => t
            .path
            .segments
            .last()
            .is_some_and(|seg| generic_arguments_mention_result(&seg.arguments)),
        _ => false,
    }
}

fn generic_arguments_mention_result(args: &syn::PathArguments) -> bool {
    let syn::PathArguments::AngleBracketed(angled) = args else {
        return false;
    };
    angled.args.iter().any(|arg| match arg {
        syn::GenericArgument::Type(t) => type_mentions_result(t),
        syn::GenericArgument::AssocType(assoc) => type_mentions_result(&assoc.ty),
        _ => false,
    })
}

/// The `let` bindings in scope for a block's value: name to initializer.
type Bindings<'a> = BTreeMap<String, &'a syn::Expr>;

/// Extends `outer` with the simple `let name = init;` bindings of a block, so a
/// value bound to a local before it is returned is traced to its initializer.
fn block_bindings<'a>(block: &'a syn::Block, outer: &Bindings<'a>) -> Bindings<'a> {
    let mut env = outer.clone();
    for stmt in &block.stmts {
        let syn::Stmt::Local(local) = stmt else {
            continue;
        };
        let pat = match &local.pat {
            syn::Pat::Type(pat_type) => pat_type.pat.as_ref(),
            other => other,
        };
        if let (syn::Pat::Ident(pat_ident), Some(init)) = (pat, &local.init) {
            env.insert(pat_ident.ident.to_string(), init.expr.as_ref());
        }
    }
    env
}

/// The single identifier a path expression names, when it names one.
fn local_name(expr: &syn::Expr) -> Option<String> {
    let syn::Expr::Path(path_expr) = expr else {
        return None;
    };
    path_expr.path.get_ident().map(ToString::to_string)
}

/// Collects every expression whose value becomes the method's output. The walk
/// descends through block tails, `async` and `unsafe` blocks, `Box::pin`,
/// `Box::new`, `Arc::new` and `Rc::new`, both arms of an `if`, every `match`
/// arm, and a local bound earlier in an enclosing block. It does not descend
/// into a closure, whose body is a separate function.
fn collect_value_expressions<'a>(
    expr: &'a syn::Expr,
    env: &Bindings<'a>,
    out: &mut Vec<&'a syn::Expr>,
) {
    match expr {
        syn::Expr::Block(b) => collect_block_value_expressions(&b.block, env, out),
        syn::Expr::Async(a) => collect_block_value_expressions(&a.block, env, out),
        syn::Expr::Unsafe(u) => collect_block_value_expressions(&u.block, env, out),
        syn::Expr::Group(g) => collect_value_expressions(&g.expr, env, out),
        syn::Expr::Paren(p) => collect_value_expressions(&p.expr, env, out),
        syn::Expr::If(if_expr) => {
            collect_block_value_expressions(&if_expr.then_branch, env, out);
            match &if_expr.else_branch {
                Some((_, else_expr)) => collect_value_expressions(else_expr, env, out),
                // The false path yields `()`, which is no `Ok(..)`.
                None => out.push(expr),
            }
        }
        syn::Expr::Match(m) => {
            for arm in &m.arms {
                collect_value_expressions(&arm.body, env, out);
            }
        }
        syn::Expr::Call(call) if call_is_transparent_wrapper(call) => {
            for arg in &call.args {
                collect_value_expressions(arg, env, out);
            }
        }
        other => match local_name(other).and_then(|name| env.get(&name).map(|e| (name, *e))) {
            Some((name, bound)) => {
                // The binding leaves scope for its own initializer, so
                // `let r = r;` cannot recurse forever.
                let mut inner = env.clone();
                inner.remove(&name);
                collect_value_expressions(bound, &inner, out);
            }
            None => out.push(other),
        },
    }
}

/// Reports whether a call wraps its one argument in a container that carries
/// the value through unchanged.
fn call_is_transparent_wrapper(call: &syn::ExprCall) -> bool {
    let syn::Expr::Path(path_expr) = call.func.as_ref() else {
        return false;
    };
    let segments: Vec<String> = path_expr
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
    call.args.len() == 1
        && matches!(
            segments.as_slice(),
            ["Box", "pin" | "new"] | ["Arc" | "Rc", "new"]
        )
}

/// Collects a block's value expressions: its tail, plus every `return` it
/// reaches without crossing a closure. A block ending in a statement yields
/// `()` and contributes nothing, so a method whose value is `()` produces an
/// empty set, which conjunct 3 rejects.
fn collect_block_value_expressions<'a>(
    block: &'a syn::Block,
    outer: &Bindings<'a>,
    out: &mut Vec<&'a syn::Expr>,
) {
    struct ReturnCollector<'a> {
        found: Vec<&'a syn::Expr>,
    }
    impl<'a> syn::visit::Visit<'a> for ReturnCollector<'a> {
        fn visit_expr_closure(&mut self, _: &'a syn::ExprClosure) {}
        fn visit_expr_return(&mut self, node: &'a syn::ExprReturn) {
            if let Some(expr) = node.expr.as_deref() {
                self.found.push(expr);
            }
            syn::visit::visit_expr_return(self, node);
        }
    }

    let env = block_bindings(block, outer);
    let mut returns = ReturnCollector { found: Vec::new() };
    syn::visit::Visit::visit_block(&mut returns, block);
    for returned in returns.found {
        collect_value_expressions(returned, &env, out);
    }
    if let Some(syn::Stmt::Expr(tail, None)) = block.stmts.last() {
        collect_value_expressions(tail, &env, out);
    }
}

/// The payload of an `Ok(payload)` construction.
fn as_ok_construction(expr: &syn::Expr) -> Option<&syn::Expr> {
    let syn::Expr::Call(call) = expr else {
        return None;
    };
    let syn::Expr::Path(path_expr) = call.func.as_ref() else {
        return None;
    };
    let is_ok = path_expr
        .path
        .segments
        .last()
        .is_some_and(|last| last.ident == "Ok");
    if is_ok && call.args.len() == 1 {
        call.args.first()
    } else {
        None
    }
}

/// Reports whether an expression is the path `None`.
fn is_none_path(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Paren(p) => is_none_path(&p.expr),
        syn::Expr::Group(g) => is_none_path(&g.expr),
        syn::Expr::Path(path_expr) => path_expr
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "None"),
        _ => false,
    }
}

/// Reports whether the body holds a `?` or constructs `Err(..)` anywhere.
fn body_can_report_failure(block: &syn::Block) -> bool {
    struct FailureScanner {
        found: bool,
    }
    impl syn::visit::Visit<'_> for FailureScanner {
        fn visit_expr_try(&mut self, node: &syn::ExprTry) {
            self.found = true;
            syn::visit::visit_expr_try(self, node);
        }
        fn visit_expr_call(&mut self, node: &syn::ExprCall) {
            if let syn::Expr::Path(path_expr) = node.func.as_ref()
                && path_expr
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == "Err")
            {
                self.found = true;
            }
            syn::visit::visit_expr_call(self, node);
        }
    }
    let mut scanner = FailureScanner { found: false };
    syn::visit::Visit::visit_block(&mut scanner, block);
    scanner.found
}

/// Conjunct 3: every value the method can produce asserts success.
fn conjunct_asserts_success(method: &syn::ImplItemFn) -> bool {
    let fallible = match &method.sig.output {
        syn::ReturnType::Default => false,
        syn::ReturnType::Type(_, ty) => type_mentions_result(ty),
    };
    if !fallible || body_can_report_failure(&method.block) {
        return false;
    }
    let mut values = Vec::new();
    collect_block_value_expressions(&method.block, &Bindings::new(), &mut values);
    !values.is_empty()
        && values
            .iter()
            .all(|expr| as_ok_construction(expr).is_some_and(|payload| !is_none_path(payload)))
}

/// The three-conjunct predicate. This function, and nothing else, decides
/// whether a capability method is a security nullifier.
fn method_is_security_nullifier(method: &syn::ImplItemFn) -> bool {
    conjunct_ignores_self(method)
        && conjunct_ignores_parameters(method)
        && conjunct_asserts_success(method)
}

// ===========================================================================
// cfg evaluation
// ===========================================================================

/// One atom of a `cfg` predicate.
enum CfgAtom {
    /// `test`, bound to false: no shipped build sets it.
    Test,
    /// `feature = "testing"`, bound by the evaluation mode.
    TestingFeature,
    /// Every other atom, free: a production build can set it either way.
    Free(String),
}

/// Classifies a `cfg` atom.
fn cfg_atom(meta: &syn::Meta) -> CfgAtom {
    match meta {
        syn::Meta::Path(path) if path.is_ident("test") => CfgAtom::Test,
        syn::Meta::Path(path) => CfgAtom::Free(quote::ToTokens::to_token_stream(path).to_string()),
        syn::Meta::NameValue(nv) => {
            let value = match &nv.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => s.value(),
                other => quote::ToTokens::to_token_stream(other).to_string(),
            };
            if nv.path.is_ident("feature") && value == "testing" {
                CfgAtom::TestingFeature
            } else {
                let name = quote::ToTokens::to_token_stream(&nv.path).to_string();
                CfgAtom::Free(format!("{name}={value}"))
            }
        }
        syn::Meta::List(list) => CfgAtom::Free(quote::ToTokens::to_token_stream(list).to_string()),
    }
}

/// The nested predicates of `not(…)`, `all(…)` or `any(…)`, or `None` for an
/// unknown combinator or an unparseable list.
fn cfg_combinator(meta: &syn::Meta) -> Option<(&'static str, Vec<syn::Meta>)> {
    let syn::Meta::List(list) = meta else {
        return None;
    };
    let name = ["not", "all", "any"]
        .into_iter()
        .find(|name| list.path.is_ident(name))?;
    let nested = list
        .parse_args_with(syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .ok()?;
    Some((name, nested.into_iter().collect()))
}

/// Collects the distinct free atoms of a predicate.
fn collect_free_atoms(meta: &syn::Meta, out: &mut Vec<String>) {
    if let Some((_, nested)) = cfg_combinator(meta) {
        for inner in &nested {
            collect_free_atoms(inner, out);
        }
        return;
    }
    if let CfgAtom::Free(key) = cfg_atom(meta)
        && !out.contains(&key)
    {
        out.push(key);
    }
}

/// Evaluates a predicate under one assignment of its free atoms.
fn eval_cfg(meta: &syn::Meta, testing_feature: bool, bound: &BTreeMap<String, bool>) -> bool {
    match cfg_combinator(meta) {
        Some(("not", nested)) => nested
            .first()
            .is_none_or(|m| !eval_cfg(m, testing_feature, bound)),
        Some(("all", nested)) => nested.iter().all(|m| eval_cfg(m, testing_feature, bound)),
        Some((_, nested)) => nested.iter().any(|m| eval_cfg(m, testing_feature, bound)),
        None => match cfg_atom(meta) {
            CfgAtom::Test => false,
            CfgAtom::TestingFeature => testing_feature,
            CfgAtom::Free(key) => bound.get(&key).copied().unwrap_or(true),
        },
    }
}

/// Reports whether some assignment of the predicate's free atoms makes it true,
/// with `test` false and `feature = "testing"` set to `testing_feature`.
///
/// Every assignment is tried, because one sample is wrong under negation and
/// both extremes are wrong for `all(unix, not(windows))`. A predicate that does
/// not parse, or that has more than 16 free atoms, counts as satisfiable, the
/// direction that keeps an item in scope.
fn cfg_satisfiable(tokens: proc_macro2::TokenStream, testing_feature: bool) -> bool {
    const MAX_FREE_ATOMS: usize = 16;
    let Ok(meta) = syn::parse2::<syn::Meta>(tokens) else {
        return true;
    };
    let mut atoms = Vec::new();
    collect_free_atoms(&meta, &mut atoms);
    if atoms.len() > MAX_FREE_ATOMS {
        return true;
    }
    (0u32..(1u32 << atoms.len())).any(|assignment| {
        let bound: BTreeMap<String, bool> = atoms
            .iter()
            .enumerate()
            .map(|(i, atom)| (atom.clone(), assignment & (1 << i) != 0))
            .collect();
        eval_cfg(&meta, testing_feature, &bound)
    })
}

/// Which builds can compile an item. The order is the lattice the walk takes
/// the minimum over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Gating {
    /// Only a build with `test` set compiles it.
    TestOnly,
    /// No build without the `testing` feature compiles it.
    TestingGated,
    /// Some build with `test` and the `testing` feature both off compiles it.
    Production,
}

/// The gating the `cfg` attributes on an item impose.
fn attrs_gating(attrs: &[syn::Attribute]) -> Gating {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .filter_map(|attr| match &attr.meta {
            syn::Meta::List(list) => Some(list.tokens.clone()),
            _ => None,
        })
        .map(|tokens| {
            if cfg_satisfiable(tokens.clone(), false) {
                Gating::Production
            } else if cfg_satisfiable(tokens, true) {
                Gating::TestingGated
            } else {
                Gating::TestOnly
            }
        })
        .fold(Gating::Production, Gating::min)
}

// ===========================================================================
// Rendering an implementing type
// ===========================================================================

/// Renders a type with every path cut to its last segment and every generic
/// argument kept, so `impl Storage for Arc<T>` and `impl Storage for
/// SqliteStorage` differ while a shortening `use` changes nothing.
fn render_type(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(p) if p.qself.is_none() => render_path(&p.path),
        syn::Type::Reference(r) => {
            let lifetime = r
                .lifetime
                .as_ref()
                .map_or_else(String::new, |l| format!("{l} "));
            let mutability = if r.mutability.is_some() { "mut " } else { "" };
            format!("&{lifetime}{mutability}{}", render_type(&r.elem))
        }
        syn::Type::TraitObject(t) => format!("dyn {}", render_bounds(&t.bounds)),
        syn::Type::ImplTrait(t) => format!("impl {}", render_bounds(&t.bounds)),
        syn::Type::Tuple(t) => format!("({})", render_list(t.elems.iter().map(render_type))),
        syn::Type::Slice(s) => format!("[{}]", render_type(&s.elem)),
        syn::Type::Array(a) => format!(
            "[{}; {}]",
            render_type(&a.elem),
            quote::ToTokens::to_token_stream(&a.len)
        ),
        syn::Type::Paren(p) => render_type(&p.elem),
        syn::Type::Group(g) => render_type(&g.elem),
        other => quote::ToTokens::to_token_stream(other).to_string(),
    }
}

fn render_list(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(", ")
}

/// A path's last segment with its generic arguments.
fn render_path(path: &syn::Path) -> String {
    let Some(last) = path.segments.last() else {
        return String::new();
    };
    let ident = last.ident.unraw().to_string();
    match &last.arguments {
        syn::PathArguments::None => ident,
        syn::PathArguments::AngleBracketed(angled) => format!(
            "{ident}<{}>",
            render_list(angled.args.iter().map(render_generic_argument))
        ),
        syn::PathArguments::Parenthesized(paren) => {
            let inputs = render_list(paren.inputs.iter().map(render_type));
            match &paren.output {
                syn::ReturnType::Default => format!("{ident}({inputs})"),
                syn::ReturnType::Type(_, out) => {
                    format!("{ident}({inputs}) -> {}", render_type(out))
                }
            }
        }
    }
}

fn render_generic_argument(arg: &syn::GenericArgument) -> String {
    match arg {
        syn::GenericArgument::Type(t) => render_type(t),
        syn::GenericArgument::Lifetime(l) => l.to_string(),
        syn::GenericArgument::AssocType(a) => format!("{} = {}", a.ident, render_type(&a.ty)),
        other => quote::ToTokens::to_token_stream(other).to_string(),
    }
}

fn render_bounds(
    bounds: &syn::punctuated::Punctuated<syn::TypeParamBound, syn::Token![+]>,
) -> String {
    bounds
        .iter()
        .map(|bound| match bound {
            syn::TypeParamBound::Trait(t) => render_path(&t.path),
            syn::TypeParamBound::Lifetime(l) => l.to_string(),
            other => quote::ToTokens::to_token_stream(other).to_string(),
        })
        .collect::<Vec<_>>()
        .join(" + ")
}

// ===========================================================================
// The walk over one parsed file
// ===========================================================================

/// One impl of a registered trait: the ratchet's unit of identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ImplRecord {
    file: String,
    trait_name: String,
    type_name: String,
    gating: Gating,
}

/// A method the detector flags.
#[derive(Debug)]
struct NullifierFinding {
    record: ImplRecord,
    method: String,
}

/// What the walk learned from one file.
#[derive(Debug, Default)]
struct FileScan {
    impls: Vec<ImplRecord>,
    findings: Vec<NullifierFinding>,
    traits_defined: BTreeSet<String>,
}

/// The directories a module's `mod` declarations resolve against: `plain` for
/// `mod name;`, `path_attr` for `#[path = "…"] mod name;`.
#[derive(Clone)]
struct ModuleDirs {
    plain: PathBuf,
    path_attr: PathBuf,
}

/// An out-of-line `mod` declaration the walk still has to resolve.
struct PendingMod {
    ident: String,
    path_attr: Option<String>,
    dirs: ModuleDirs,
    gating: Gating,
}

/// The walk over one file's items.
struct FileWalk<'a> {
    rel: &'a str,
    registry: &'a BTreeSet<String>,
    scan: FileScan,
    pending: Vec<PendingMod>,
}

impl<'a> FileWalk<'a> {
    fn new(rel: &'a str, registry: &'a BTreeSet<String>) -> Self {
        Self {
            rel,
            registry,
            scan: FileScan::default(),
            pending: Vec::new(),
        }
    }

    fn items(
        &mut self,
        items: &[syn::Item],
        gating: Gating,
        dirs: &ModuleDirs,
    ) -> Result<(), String> {
        for item in items {
            match item {
                syn::Item::Mod(item_mod) => self.module(item_mod, gating, dirs)?,
                // A trait impl written in a function body or a `const _`
                // initializer applies crate-wide, so both are opened.
                syn::Item::Fn(item_fn) => {
                    let inner = gating.min(attrs_gating(&item_fn.attrs));
                    if inner != Gating::TestOnly {
                        self.block_items(&item_fn.block, inner, dirs)?;
                    }
                }
                syn::Item::Const(item_const) => {
                    let inner = gating.min(attrs_gating(&item_const.attrs));
                    if let syn::Expr::Block(b) = item_const.expr.as_ref()
                        && inner != Gating::TestOnly
                    {
                        self.block_items(&b.block, inner, dirs)?;
                    }
                }
                syn::Item::Trait(item_trait) => {
                    let name = item_trait.ident.unraw().to_string();
                    if self.registry.contains(&name) {
                        self.scan.traits_defined.insert(name);
                    }
                }
                syn::Item::Impl(item_impl) => self.trait_impl(item_impl, gating),
                _ => {}
            }
        }
        Ok(())
    }

    fn block_items(
        &mut self,
        block: &syn::Block,
        gating: Gating,
        dirs: &ModuleDirs,
    ) -> Result<(), String> {
        for stmt in &block.stmts {
            if let syn::Stmt::Item(item) = stmt {
                self.items(std::slice::from_ref(item), gating, dirs)?;
            }
        }
        Ok(())
    }

    fn module(
        &mut self,
        item_mod: &syn::ItemMod,
        gating: Gating,
        dirs: &ModuleDirs,
    ) -> Result<(), String> {
        let inner = gating.min(attrs_gating(&item_mod.attrs));
        if inner == Gating::TestOnly {
            return Ok(());
        }
        let ident = item_mod.ident.unraw().to_string();
        let path_attr = path_attribute(&item_mod.attrs)
            .map_err(|err| format!("{}: `mod {ident}` carries {err}", self.rel))?;
        if let Some((_, items)) = &item_mod.content {
            let child = dirs.plain.join(&ident);
            let child_dirs = ModuleDirs {
                plain: child.clone(),
                path_attr: child,
            };
            return self.items(items, inner, &child_dirs);
        }
        self.pending.push(PendingMod {
            ident,
            path_attr,
            dirs: dirs.clone(),
            gating: inner,
        });
        Ok(())
    }

    fn trait_impl(&mut self, item_impl: &syn::ItemImpl, gating: Gating) {
        let Some((None, trait_path, _)) = &item_impl.trait_ else {
            return;
        };
        let Some(trait_name) = trait_path
            .segments
            .last()
            .map(|s| s.ident.unraw().to_string())
        else {
            return;
        };
        let impl_gating = gating.min(attrs_gating(&item_impl.attrs));
        if !self.registry.contains(&trait_name) || impl_gating == Gating::TestOnly {
            return;
        }
        let record = ImplRecord {
            file: self.rel.to_owned(),
            trait_name,
            type_name: render_type(&item_impl.self_ty),
            gating: impl_gating,
        };
        if impl_gating == Gating::Production {
            for impl_item in &item_impl.items {
                if let syn::ImplItem::Fn(method) = impl_item
                    && attrs_gating(&method.attrs) == Gating::Production
                    && method_is_security_nullifier(method)
                {
                    self.scan.findings.push(NullifierFinding {
                        record: record.clone(),
                        method: method.sig.ident.unraw().to_string(),
                    });
                }
            }
        }
        self.scan.impls.push(record);
    }
}

/// The value of a `#[path = "…"]` attribute, if the item carries one.
fn path_attribute(attrs: &[syn::Attribute]) -> Result<Option<String>, String> {
    for attr in attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        return match &attr.meta {
            syn::Meta::NameValue(syn::MetaNameValue {
                value:
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(s),
                        ..
                    }),
                ..
            }) => Ok(Some(s.value())),
            _ => Err("a `#[path]` whose value is not a string literal".to_owned()),
        };
    }
    Ok(None)
}

/// Scans fixture source the way the workspace walk scans a file, as a
/// production crate root. A fixture holds inline modules only.
fn scan_fixture(src: &str) -> Result<FileScan, String> {
    let file = syn::parse_file(src).map_err(|err| format!("fixture does not parse: {err}"))?;
    let registry = registered_trait_names();
    let mut walk = FileWalk::new("fixture.rs", &registry);
    let dirs = ModuleDirs {
        plain: PathBuf::from("fixture"),
        path_attr: PathBuf::from("fixture"),
    };
    walk.items(&file.items, attrs_gating(&file.attrs), &dirs)?;
    if !walk.pending.is_empty() {
        return Err("a fixture declares an out-of-line module".to_owned());
    }
    Ok(walk.scan)
}

// ===========================================================================
// The walk over every shipped crate
// ===========================================================================

/// The workspace root, from this crate's manifest directory.
fn workspace_root() -> Result<PathBuf, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "scp-testing's manifest directory has no workspace root".to_owned())
}

/// The lines one of the shipped-feature-graph gate's print modes writes.
fn feature_graph_list(workspace: &Path, mode: &str) -> Result<Vec<String>, String> {
    let out = Command::new("bash")
        .arg("scripts/check-shipped-feature-graph.sh")
        .arg(mode)
        .current_dir(workspace)
        .output()
        .map_err(|err| format!("cannot run the shipped-feature-graph gate {mode}: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "the shipped-feature-graph gate {mode} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if lines.is_empty() {
        return Err(format!(
            "the shipped-feature-graph gate {mode} printed nothing"
        ));
    }
    Ok(lines)
}

/// The root file of every library and binary target of each named crate, read
/// from `cargo metadata`. A name with no such target fails.
fn crate_roots(workspace: &Path, crates: &[String]) -> Result<Vec<(String, PathBuf)>, String> {
    const ROOT_KINDS: &[&str] = &[
        "lib",
        "rlib",
        "dylib",
        "cdylib",
        "staticlib",
        "proc-macro",
        "bin",
    ];
    let out = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(workspace.join("Cargo.toml"))
        .output()
        .map_err(|err| format!("cannot run cargo metadata: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let metadata: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|err| format!("cargo metadata wrote invalid JSON: {err}"))?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata wrote no `packages` array")?;
    let mut roots = Vec::new();
    for name in crates {
        let package = packages
            .iter()
            .find(|p| p["name"].as_str() == Some(name.as_str()))
            .ok_or_else(|| format!("permitted crate `{name}` is not a workspace package"))?;
        let before = roots.len();
        for target in package["targets"].as_array().into_iter().flatten() {
            let is_root = target["kind"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|kind| kind.as_str().is_some_and(|k| ROOT_KINDS.contains(&k)));
            if let (true, Some(src)) = (is_root, target["src_path"].as_str()) {
                roots.push((name.clone(), PathBuf::from(src)));
            }
        }
        if roots.len() == before {
            return Err(format!(
                "permitted crate `{name}` has no library or binary target"
            ));
        }
    }
    Ok(roots)
}

/// Resolves an out-of-line `mod` declaration to its file.
fn resolve_module(pending: &PendingMod) -> Result<PathBuf, String> {
    if let Some(path) = &pending.path_attr {
        let candidate = pending.dirs.path_attr.join(path);
        return if candidate.is_file() {
            Ok(candidate)
        } else {
            Err(format!(
                "`#[path = \"{path}\"] mod {};` names {}, which is not a file",
                pending.ident,
                candidate.display()
            ))
        };
    }
    let flat = pending.dirs.plain.join(format!("{}.rs", pending.ident));
    let nested = pending.dirs.plain.join(&pending.ident).join("mod.rs");
    [flat.clone(), nested.clone()]
        .into_iter()
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| {
            format!(
                "`mod {};` resolves to neither {} nor {}",
                pending.ident,
                flat.display(),
                nested.display()
            )
        })
}

/// The result of walking every shipped crate.
struct WorkspaceScan {
    workspace: PathBuf,
    /// Each walked file's scan, keyed by canonical path. A file reached again
    /// under a wider gating is walked again and its entry replaced, so one impl
    /// never yields two readings.
    files: BTreeMap<PathBuf, FileScan>,
    permitted_crates: Vec<String>,
    crates_walked: BTreeSet<String>,
}

impl WorkspaceScan {
    fn impls(&self) -> impl Iterator<Item = &ImplRecord> {
        self.files.values().flat_map(|f| f.impls.iter())
    }

    fn findings(&self) -> impl Iterator<Item = &NullifierFinding> {
        self.files.values().flat_map(|f| f.findings.iter())
    }

    fn traits_defined(&self) -> BTreeSet<String> {
        self.files
            .values()
            .flat_map(|f| f.traits_defined.iter().cloned())
            .collect()
    }
}

/// Walks the module tree of every crate the shipped-feature-graph gate permits.
fn scan_workspace() -> Result<WorkspaceScan, String> {
    let workspace = workspace_root()?;
    let permitted_crates = feature_graph_list(&workspace, "--print-permitted-crates")?;
    let roots = crate_roots(&workspace, &permitted_crates)?;
    let registry = registered_trait_names();
    let mut scan = WorkspaceScan {
        workspace,
        files: BTreeMap::new(),
        permitted_crates,
        crates_walked: BTreeSet::new(),
    };
    let mut visited: BTreeMap<PathBuf, Gating> = BTreeMap::new();
    for (crate_name, root) in roots {
        let mut stack = vec![(root, Gating::Production, true)];
        while let Some((path, gating, owns_directory)) = stack.pop() {
            let pending = walk_file(
                &mut scan,
                &mut visited,
                &registry,
                &path,
                gating,
                owns_directory,
            )?;
            for module in pending {
                let child =
                    resolve_module(&module).map_err(|err| format!("{}: {err}", path.display()))?;
                stack.push((child, module.gating, module.path_attr.is_some()));
            }
        }
        scan.crates_walked.insert(crate_name);
    }
    Ok(scan)
}

/// Walks one module file and returns its out-of-line `mod` declarations.
/// `owns_directory` marks a crate root or a `#[path]`-loaded file, whose
/// `mod name;` resolves beside it the way a `mod.rs` file's does.
fn walk_file(
    scan: &mut WorkspaceScan,
    visited: &mut BTreeMap<PathBuf, Gating>,
    registry: &BTreeSet<String>,
    path: &Path,
    gating: Gating,
    owns_directory: bool,
) -> Result<Vec<PendingMod>, String> {
    let canonical = path
        .canonicalize()
        .map_err(|err| format!("cannot resolve {}: {err}", path.display()))?;
    if visited.get(&canonical).is_some_and(|seen| *seen >= gating) {
        return Ok(Vec::new());
    }
    visited.insert(canonical.clone(), gating);
    let src = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let file = syn::parse_file(&src)
        .map_err(|err| format!("syn cannot parse {}: {err}", path.display()))?;
    let file_gating = gating.min(attrs_gating(&file.attrs));
    if file_gating == Gating::TestOnly {
        scan.files.remove(&canonical);
        return Ok(Vec::new());
    }
    let rel = path
        .strip_prefix(&scan.workspace)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned());
    let plain = if owns_directory || matches!(stem.as_deref(), Some("lib" | "main" | "mod")) {
        parent.to_path_buf()
    } else {
        parent.join(stem.unwrap_or_default())
    };
    let dirs = ModuleDirs {
        plain,
        path_attr: parent.to_path_buf(),
    };
    let mut walk = FileWalk::new(&rel, registry);
    walk.items(&file.items, file_gating, &dirs)
        .map_err(|err| format!("{}: {err}", path.display()))?;
    scan.files.insert(canonical, walk.scan);
    Ok(walk.pending)
}

// ===========================================================================
// Step 3 gates: the detector
// ===========================================================================

/// SCP-CAPSEL-8012: no method of a registered trait's production impl, in any
/// shipped crate, reads nothing and still reports success.
#[test]
fn no_capability_trait_impl_is_a_security_nullifier() -> Result<(), String> {
    let scan = scan_workspace()?;
    let findings: Vec<String> = scan
        .findings()
        .map(|f| {
            format!(
                "  {} ({}): impl {} for {} :: {}",
                f.record.file,
                capability_of(&f.record.trait_name),
                f.record.trait_name,
                f.record.type_name,
                f.method
            )
        })
        .collect();
    assert!(
        findings.is_empty(),
        "spec 17 §17.17.2 SCP-CAPSEL-8012: {} capability-trait method(s) read neither \
         `self` nor a parameter and still report success. Make each one fail closed (a \
         typed error, or the protocol's absent state), or gate the whole arm behind \
         `#[cfg(feature = \"testing\")]` so scripts/check-shipped-feature-graph.sh proves \
         it absent:\n{}",
        findings.len(),
        findings.join("\n")
    );
    Ok(())
}

/// Scope integrity: every registered name is defined in a scanned file, and has
/// a production impl unless [`TRAITS_WITHOUT_PRODUCTION_IMPLS`] names it. A
/// renamed trait or a broken walk would otherwise leave the predicate running
/// against nothing while the gate passes.
#[test]
fn registry_resolves_in_the_scanned_tree() -> Result<(), String> {
    let scan = scan_workspace()?;
    let registry = registered_trait_names();
    let defined = scan.traits_defined();
    let implemented: BTreeSet<&str> = scan
        .impls()
        .filter(|r| r.gating == Gating::Production)
        .map(|r| r.trait_name.as_str())
        .collect();

    let undefined: Vec<&String> = registry.iter().filter(|t| !defined.contains(*t)).collect();
    assert!(
        undefined.is_empty(),
        "registered capability traits defined in no scanned file (renamed or moved \
         out of every shipped crate): {undefined:?}"
    );
    let unlisted: Vec<&&str> = TRAITS_WITHOUT_PRODUCTION_IMPLS
        .iter()
        .filter(|t| !registry.contains(**t))
        .collect();
    assert!(
        unlisted.is_empty(),
        "TRAITS_WITHOUT_PRODUCTION_IMPLS names traits the registry does not: {unlisted:?}"
    );
    let lost: Vec<&String> = registry
        .iter()
        .filter(|t| {
            !implemented.contains(t.as_str())
                && !TRAITS_WITHOUT_PRODUCTION_IMPLS.contains(&t.as_str())
        })
        .collect();
    assert!(
        lost.is_empty(),
        "registered capability traits with no production impl, which the predicate \
         therefore runs against for nothing: {lost:?}"
    );
    let gained: Vec<&&str> = TRAITS_WITHOUT_PRODUCTION_IMPLS
        .iter()
        .filter(|t| implemented.contains(**t))
        .collect();
    assert!(
        gained.is_empty(),
        "these traits gained a production impl; remove them from \
         TRAITS_WITHOUT_PRODUCTION_IMPLS and classify the arm in ADR-062: {gained:?}"
    );
    Ok(())
}

/// Scope integrity: the walk parsed the root of every crate the
/// shipped-feature-graph gate permits, so a broken walk fails by crate name.
#[test]
fn walk_parses_the_root_of_every_permitted_crate() -> Result<(), String> {
    let scan = scan_workspace()?;
    let missing: Vec<&String> = scan
        .permitted_crates
        .iter()
        .filter(|c| !scan.crates_walked.contains(*c))
        .collect();
    assert!(
        missing.is_empty(),
        "the walk parsed no root file of these permitted crates: {missing:?}"
    );
    assert_eq!(
        scan.crates_walked.len(),
        scan.permitted_crates.len(),
        "the walk covered crates the permitted list does not name"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Detector fixtures that must be flagged
// ---------------------------------------------------------------------------

/// The number of findings the gate's scan reports for fixture source.
fn fixture_findings(src: &str) -> Result<usize, String> {
    scan_fixture(src).map(|scan| scan.findings.len())
}

/// A constant-success `Storage::store` on a type whose name a name-keyed
/// check passes.
const SECURE_VAULT: &str = "
    struct SecureVault;
    impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { Ok(()) }
    }
";

#[test]
fn detector_flags_constant_success_under_an_innocent_name() -> Result<(), String> {
    assert_eq!(fixture_findings(SECURE_VAULT)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_default_payload() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { Ok(Default::default()) }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_success_bound_to_a_local_first() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { let r = Ok(()); r }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_success_on_both_arms_of_an_if() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            if true { Ok(()) } else { Ok(()) }
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_success_inside_an_async_block() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8])
            -> impl Future<Output = Result<(), StorageError>> + Send { async { Ok(()) } }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_success_inside_a_pinned_box() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8])
            -> Pin<Box<dyn Future<Output = Result<(), StorageError>> + Send + '_>> {
            Box::pin(async move { Ok(()) })
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_an_early_return_of_success() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn load(&self, _k: &str) -> Result<Vec<u8>, StorageError> { return Ok(Vec::new()); }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// The shape of the deleted no-op saga journal: it reports an empty set of
/// unresolved sagas without reading any journal.
#[test]
fn detector_flags_an_empty_journal_read() -> Result<(), String> {
    let src = "impl SagaJournal for QuietJournal {
        fn load_unresolved(&self) -> Result<Vec<Entry>, E> { Ok(Vec::new()) }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// Pins the any-assignment rule: every non-wasm build compiles this impl.
#[test]
fn detector_flags_an_impl_under_a_negated_target_cfg() -> Result<(), String> {
    let src = format!("#[cfg(not(target_arch = \"wasm32\"))] mod native {{ {SECURE_VAULT} }}");
    assert_eq!(fixture_findings(&src)?, 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Detector fixtures that must pass
// ---------------------------------------------------------------------------

#[test]
fn detector_passes_a_method_that_reads_self() -> Result<(), String> {
    let src = "impl Storage for Vault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            let _backend = &self.inner;
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// `NoOpRelayQuerier::query`'s shape: honest absence (ADR-062 §Decision 5).
#[test]
fn detector_passes_the_absent_state() -> Result<(), String> {
    let src = "impl MultiRelayQuerier for Nothing {
        fn query(&self, _did: &str, _urls: &[String])
            -> impl Future<Output = Result<Option<RelayRecord>, IdentityError>> + Send {
            async { Ok(None) }
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_typed_error() -> Result<(), String> {
    let src = "impl KeyCustody for Unavailable {
        async fn sign(&self, _key: &KeyHandle, _data: &[u8]) -> Result<Signature, PlatformError> {
            Err(PlatformError::CustodyUnavailable)
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_method_that_awaits_a_backend() -> Result<(), String> {
    let src = "impl BlobStorage for Store {
        async fn purge_expired(&self) -> Result<usize, StorageError> {
            let purged = backend_purge().await;
            Ok(purged)
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// `generate_ephemeral_ed25519_seed`'s shape: it reads neither `self` nor a
/// parameter, and draws its answer from the operating system.
#[test]
fn detector_passes_a_method_that_draws_from_os_rng() -> Result<(), String> {
    let src = "impl KeyCustody for FileKeyCustody {
        fn generate_ephemeral_ed25519_seed(&self)
            -> impl Future<Output = Result<Zeroizing<[u8; 32]>, PlatformError>> + Send {
            async move {
                let mut seed = Zeroizing::new([0u8; 32]);
                rand::rngs::OsRng.fill_bytes(seed.as_mut());
                Ok(seed)
            }
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_method_that_reads_self_inside_a_macro() -> Result<(), String> {
    let src = "impl Storage for Vault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            let _label = format!(\"{}\", self.name);
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// A `testing`-gated arm is the shipped-feature-graph gate's to prove absent.
#[test]
fn detector_passes_a_testing_gated_impl_and_records_its_gating() -> Result<(), String> {
    let scan = scan_fixture(&format!(
        "#[cfg(feature = \"testing\")] mod fakes {{ {SECURE_VAULT} }}"
    ))?;
    assert_eq!(scan.findings.len(), 0);
    let gatings: Vec<Gating> = scan.impls.iter().map(|r| r.gating).collect();
    assert_eq!(gatings, vec![Gating::TestingGated]);
    Ok(())
}

#[test]
fn detector_passes_and_skips_a_test_only_impl() -> Result<(), String> {
    let scan = scan_fixture(&format!("#[cfg(test)] mod tests {{ {SECURE_VAULT} }}"))?;
    assert_eq!(scan.findings.len(), 0);
    assert!(scan.impls.is_empty(), "a cfg(test) impl is not recorded");
    Ok(())
}

#[test]
fn detector_passes_and_skips_an_unregistered_trait() -> Result<(), String> {
    let src = "impl SignedRecord for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { Ok(()) }
    }";
    let scan = scan_fixture(src)?;
    assert_eq!(scan.findings.len(), 0);
    assert!(
        scan.impls.is_empty(),
        "an unregistered trait's impl is not recorded"
    );
    Ok(())
}

#[test]
fn cfg_evaluator_tries_every_assignment_of_the_free_atoms() -> Result<(), String> {
    let cases: &[(&str, Gating)] = &[
        ("test", Gating::TestOnly),
        ("feature = \"testing\"", Gating::TestingGated),
        ("any(test, feature = \"testing\")", Gating::TestingGated),
        ("all(test, feature = \"testing\")", Gating::TestOnly),
        ("all(test, unix)", Gating::TestOnly),
        ("not(test)", Gating::Production),
        ("not(feature = \"testing\")", Gating::Production),
        ("not(target_arch = \"wasm32\")", Gating::Production),
        ("all(unix, not(windows))", Gating::Production),
        ("all(unix, not(unix))", Gating::TestOnly),
        (
            "all(feature = \"testing\", not(unix), unix)",
            Gating::TestOnly,
        ),
        (
            "any(feature = \"testing\", feature = \"sqlite\")",
            Gating::Production,
        ),
        (
            "all(feature = \"testing\", feature = \"sqlite\")",
            Gating::TestingGated,
        ),
    ];
    for (predicate, expected) in cases {
        let attrs = syn::parse_file(&format!("#[cfg({predicate})] struct S;"))
            .map_err(|err| format!("cfg({predicate}) does not parse: {err}"))?
            .items;
        let gating = match attrs.first() {
            Some(syn::Item::Struct(s)) => attrs_gating(&s.attrs),
            _ => return Err(format!("cfg({predicate}) fixture holds no struct")),
        };
        assert_eq!(gating, *expected, "cfg({predicate}) evaluated wrongly");
    }
    Ok(())
}

#[test]
fn type_renderer_cuts_paths_and_keeps_generics() -> Result<(), String> {
    let cases: &[(&str, &str)] = &[
        ("crate::sqlite::SqliteStorage", "SqliteStorage"),
        ("std::sync::Arc<T>", "Arc<T>"),
        ("Arc<dyn crate::Storage + Send>", "Arc<dyn Storage + Send>"),
        ("&'a mut Foo<'a, u8>", "&'a mut Foo<'a, u8>"),
        (
            "Box<dyn Fn(u8) -> Result<(), E>>",
            "Box<dyn Fn(u8) -> Result<(), E>>",
        ),
    ];
    for (written, rendered) in cases {
        let ty: syn::Type =
            syn::parse_str(written).map_err(|err| format!("{written} does not parse: {err}"))?;
        assert_eq!(render_type(&ty), *rendered, "rendering of {written}");
    }
    Ok(())
}

// ===========================================================================
// Step 4: the impl-inventory ratchet
// ===========================================================================
//
// The ratchet freezes, by identity and never by count, every production and
// `testing`-gated impl of a registered trait, the registry, and the three lists
// that admit code to a shipped path: `scripts/pure-helpers-allowlist.txt` and
// the shipped-feature-graph gate's permitted features and permitted crates. An
// allowlist entry is where a camouflaging change would put itself, so growth in
// any of them moves this baseline as a second visible enforcement-file diff.
// Keying on identity is what makes deleting one impl and adding another in the
// same commit fail, the reason `ratchet/block-in-place-count.json` moved from
// per-crate counts to per-file entries. No field records whether production
// code constructs the type: that is use-site name resolution, which the AST-gate
// lesson forbids.

/// The committed baseline.
const BASELINE: &str = "ratchet/capability-impl-inventory.json";

/// The frozen lists, by the key the baseline files them under.
const FROZEN_LISTS: [&str; 3] = [
    "permitted_crates",
    "permitted_features",
    "pure_helpers_allowlist",
];

impl Gating {
    const fn label(self) -> &'static str {
        match self {
            Self::TestOnly => "test-only",
            Self::TestingGated => "testing-gated",
            Self::Production => "production",
        }
    }

    /// Parses a baseline record's gating. `test-only` impls are not recorded.
    fn from_label(label: &str) -> Result<Self, String> {
        match label {
            "production" => Ok(Self::Production),
            "testing-gated" => Ok(Self::TestingGated),
            other => Err(format!(
                "gating `{other}` is neither `production` nor `testing-gated`"
            )),
        }
    }
}

/// What a human decided a production impl is. A production nullifier has no
/// representable value, so it has no representable record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Classification {
    /// A backend that does the work the capability names.
    RealBackend,
    /// Loses state on restart and nullifies no security property
    /// (SCP-CAPSEL-8010).
    DurabilityOnly,
    /// Returns a typed error or the protocol's absent state, or no value can
    /// construct it.
    FailClosed,
}

impl Classification {
    fn parse(label: &str) -> Result<Self, String> {
        match label {
            "real-backend" => Ok(Self::RealBackend),
            "durability-only" => Ok(Self::DurabilityOnly),
            "fail-closed" => Ok(Self::FailClosed),
            "nullifier" => Err(
                "classification `nullifier` is not representable: SCP-CAPSEL-8012 forbids a \
                 nullifier arm on a production path, so fix the impl or gate it behind \
                 `feature = \"testing\"`"
                    .to_owned(),
            ),
            other => Err(format!(
                "classification `{other}` is not one of `real-backend`, `durability-only`, \
                 `fail-closed`"
            )),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::RealBackend => "real-backend",
            Self::DurabilityOnly => "durability-only",
            Self::FailClosed => "fail-closed",
        }
    }
}

/// The members the ratchet compares.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Inventory {
    /// Each impl identity and how many identical impls carry it.
    impls: BTreeMap<ImplRecord, u64>,
    /// The sorted registered trait names.
    registry: Vec<String>,
    /// Each frozen list, keyed as [`FROZEN_LISTS`] names it.
    frozen_lists: BTreeMap<String, Vec<String>>,
}

/// The parsed baseline: the inventory plus each production record's
/// classification and reason.
#[derive(Debug, Clone)]
struct Baseline {
    inventory: Inventory,
    classifications: BTreeMap<ImplRecord, (Classification, String)>,
}

fn json_string(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<String, String> {
    object
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| format!("missing or non-string `{key}`"))
}

fn json_string_array(value: Option<&serde_json::Value>, what: &str) -> Result<Vec<String>, String> {
    value
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("`{what}` is missing or not an array"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("`{what}` holds a non-string entry"))
        })
        .collect()
}

/// One baseline record: its identity, its count, and its classification.
type ParsedRecord = (ImplRecord, u64, Option<(Classification, String)>);

fn parse_record(value: &serde_json::Value) -> Result<ParsedRecord, String> {
    const KEYS: &[&str] = &[
        "classification",
        "file",
        "gating",
        "impl_count",
        "reason",
        "trait",
        "type",
    ];
    let object = value
        .as_object()
        .ok_or("an `impls` entry is not an object")?;
    if let Some(key) = object.keys().find(|k| !KEYS.contains(&k.as_str())) {
        return Err(format!("unknown record key `{key}`"));
    }
    let record = ImplRecord {
        file: json_string(object, "file")?,
        trait_name: json_string(object, "trait")?,
        type_name: json_string(object, "type")?,
        gating: Gating::from_label(&json_string(object, "gating")?)?,
    };
    let count = object
        .get("impl_count")
        .and_then(serde_json::Value::as_u64)
        .filter(|n| *n >= 1)
        .ok_or_else(|| format!("{record:?}: `impl_count` is not a positive integer"))?;
    let classification = match record.gating {
        Gating::Production => {
            let label =
                json_string(object, "classification").map_err(|e| format!("{record:?}: {e}"))?;
            let class = Classification::parse(&label).map_err(|e| format!("{record:?}: {e}"))?;
            let reason = json_string(object, "reason").map_err(|e| format!("{record:?}: {e}"))?;
            if reason.trim().is_empty() {
                return Err(format!("{record:?}: `reason` is empty"));
            }
            Some((class, reason))
        }
        _ if object.contains_key("classification") || object.contains_key("reason") => {
            return Err(format!(
                "{record:?}: a `testing`-gated record carries no classification; the \
                 shipped-feature-graph gate proves it absent"
            ));
        }
        _ => None,
    };
    Ok((record, count, classification))
}

/// Parses the baseline, rejecting an unknown key, a duplicate identity, an
/// unsorted registry, a missing or extra frozen list, and any classification a
/// production record may not carry.
fn parse_baseline(json: &str) -> Result<Baseline, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|err| format!("{BASELINE} is not JSON: {err}"))?;
    let top = value.as_object().ok_or("the baseline is not an object")?;
    if let Some(key) = top.keys().find(|k| {
        !k.starts_with('_') && !["impls", "registry", "frozen_lists"].contains(&k.as_str())
    }) {
        return Err(format!("unknown baseline key `{key}`"));
    }
    let mut impls = BTreeMap::new();
    let mut classifications = BTreeMap::new();
    let records = top
        .get("impls")
        .and_then(serde_json::Value::as_array)
        .ok_or("`impls` is missing")?;
    for entry in records {
        let (record, count, classification) = parse_record(entry)?;
        if let Some(class) = classification {
            classifications.insert(record.clone(), class);
        }
        if impls.insert(record.clone(), count).is_some() {
            return Err(format!(
                "{record:?} appears twice; raise its `impl_count` instead"
            ));
        }
    }
    let registry = json_string_array(top.get("registry"), "registry")?;
    if registry.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("`registry` is not sorted and unique".to_owned());
    }
    let lists = top
        .get("frozen_lists")
        .and_then(serde_json::Value::as_object)
        .ok_or("`frozen_lists` is missing")?;
    if lists.len() != FROZEN_LISTS.len() {
        return Err(format!("`frozen_lists` must hold exactly {FROZEN_LISTS:?}"));
    }
    let mut frozen_lists = BTreeMap::new();
    for name in FROZEN_LISTS {
        frozen_lists.insert(name.to_owned(), json_string_array(lists.get(name), name)?);
    }
    Ok(Baseline {
        inventory: Inventory {
            impls,
            registry,
            frozen_lists,
        },
        classifications,
    })
}

/// The lines of `scripts/pure-helpers-allowlist.txt`, comments and blank lines
/// dropped.
fn pure_helpers_allowlist(workspace: &Path) -> Result<Vec<String>, String> {
    let path = workspace.join("scripts/pure-helpers-allowlist.txt");
    let text = std::fs::read_to_string(&path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect())
}

/// The inventory the workspace holds now.
fn scanned_inventory(scan: &WorkspaceScan) -> Result<Inventory, String> {
    let mut impls = BTreeMap::new();
    for record in scan.impls() {
        *impls.entry(record.clone()).or_insert(0) += 1;
    }
    let mut frozen_lists = BTreeMap::new();
    frozen_lists.insert("permitted_crates".to_owned(), scan.permitted_crates.clone());
    frozen_lists.insert(
        "permitted_features".to_owned(),
        feature_graph_list(&scan.workspace, "--print-permitted-features")?,
    );
    frozen_lists.insert(
        "pure_helpers_allowlist".to_owned(),
        pure_helpers_allowlist(&scan.workspace)?,
    );
    Ok(Inventory {
        impls,
        registry: registered_trait_names().into_iter().collect(),
        frozen_lists,
    })
}

/// Renders an inventory in the baseline's shape. A production record the
/// baseline does not classify is written `UNCLASSIFIED`, which the parser
/// rejects, so the rendering cannot be pasted in without a human decision.
fn render_inventory(
    inventory: &Inventory,
    classifications: &BTreeMap<ImplRecord, (Classification, String)>,
) -> String {
    let impls: Vec<serde_json::Value> = inventory
        .impls
        .iter()
        .map(|(record, count)| {
            let mut object = serde_json::Map::new();
            if record.gating == Gating::Production {
                let (class, reason) = classifications.get(record).map_or(
                    ("UNCLASSIFIED", "read the impl, then classify it"),
                    |(c, r)| (c.label(), r.as_str()),
                );
                object.insert("classification".to_owned(), class.into());
                object.insert("file".to_owned(), record.file.clone().into());
                object.insert("gating".to_owned(), record.gating.label().into());
                object.insert("impl_count".to_owned(), (*count).into());
                object.insert("reason".to_owned(), reason.into());
            } else {
                object.insert("file".to_owned(), record.file.clone().into());
                object.insert("gating".to_owned(), record.gating.label().into());
                object.insert("impl_count".to_owned(), (*count).into());
            }
            object.insert("trait".to_owned(), record.trait_name.clone().into());
            object.insert("type".to_owned(), record.type_name.clone().into());
            serde_json::Value::Object(object)
        })
        .collect();
    let rendered = serde_json::json!({
        "impls": impls,
        "registry": inventory.registry,
        "frozen_lists": inventory.frozen_lists,
    });
    serde_json::to_string_pretty(&rendered).unwrap_or_default()
}

/// Every difference between two string sets, as `+`/`-` lines.
fn set_differences<'a>(
    label: &str,
    baseline: impl Iterator<Item = &'a String>,
    scanned: impl Iterator<Item = &'a String>,
    out: &mut Vec<String>,
) {
    let baseline: BTreeSet<&String> = baseline.collect();
    let scanned: BTreeSet<&String> = scanned.collect();
    for added in scanned.difference(&baseline) {
        out.push(format!("  + {label}: {added}"));
    }
    for removed in baseline.difference(&scanned) {
        out.push(format!("  - {label}: {removed}"));
    }
}

/// Compares a scanned inventory with the baseline by identity. The error names
/// each difference, then prints the baseline's JSON and the scan's JSON.
fn compare(baseline: &Baseline, scanned: &Inventory) -> Result<(), String> {
    if baseline.inventory == *scanned {
        return Ok(());
    }
    let mut lines = Vec::new();
    let describe = |(r, n): (&ImplRecord, &u64)| {
        format!(
            "impl {} for {} in {} ({}) x{n}",
            r.trait_name,
            r.type_name,
            r.file,
            r.gating.label()
        )
    };
    let base: Vec<String> = baseline.inventory.impls.iter().map(describe).collect();
    let scan: Vec<String> = scanned.impls.iter().map(describe).collect();
    set_differences("impl", base.iter(), scan.iter(), &mut lines);
    set_differences(
        "registry",
        baseline.inventory.registry.iter(),
        scanned.registry.iter(),
        &mut lines,
    );
    for name in FROZEN_LISTS {
        let empty = Vec::new();
        set_differences(
            name,
            baseline
                .inventory
                .frozen_lists
                .get(name)
                .unwrap_or(&empty)
                .iter(),
            scanned.frozen_lists.get(name).unwrap_or(&empty).iter(),
            &mut lines,
        );
    }
    if lines.is_empty() {
        lines.push("  a frozen list holds the same entries in a different order".to_owned());
    }
    Err(format!(
        "{BASELINE} differs from the workspace (+ is in the workspace only, - in the \
         baseline only). Read each differing impl and record a human decision; printing \
         is not approving.\n{}\n\nBASELINE:\n{}\n\nSCANNED:\n{}",
        lines.join("\n"),
        render_inventory(&baseline.inventory, &baseline.classifications),
        render_inventory(scanned, &baseline.classifications)
    ))
}

/// G1 step 4: the workspace's capability-trait impls, the registry and the
/// frozen lists equal the committed baseline.
#[test]
fn capability_impl_inventory_matches_the_baseline() -> Result<(), String> {
    let scan = scan_workspace()?;
    let path = scan.workspace.join(BASELINE);
    let text = std::fs::read_to_string(&path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let baseline = parse_baseline(&text)?;
    let outcome = compare(&baseline, &scanned_inventory(&scan)?);
    assert!(outcome.is_ok(), "{}", outcome.err().unwrap_or_default());
    Ok(())
}

// ---------------------------------------------------------------------------
// Ratchet fixtures
// ---------------------------------------------------------------------------

/// A small baseline the fixtures mutate.
const FIXTURE_BASELINE: &str = r#"{
  "_comment": "fixture",
  "impls": [
    {"classification": "real-backend", "file": "a.rs", "gating": "production", "impl_count": 1,
     "reason": "a real store", "trait": "Storage", "type": "SqliteStorage"},
    {"classification": "fail-closed", "file": "b.rs", "gating": "production", "impl_count": 2,
     "reason": "returns a typed error", "trait": "DhtClient", "type": "DisabledDhtClient"},
    {"file": "c.rs", "gating": "testing-gated", "impl_count": 1,
     "trait": "KeyCustody", "type": "InMemoryKeyCustody"}
  ],
  "registry": ["DhtClient", "KeyCustody", "Storage"],
  "frozen_lists": {
    "permitted_crates": ["scp-core"],
    "permitted_features": ["scp-core/default"],
    "pure_helpers_allowlist": ["crates/scp-ffi/src/x.rs::f"]
  }
}"#;

fn fixture_baseline() -> Result<Baseline, String> {
    parse_baseline(FIXTURE_BASELINE)
}

fn fixture_record(file: &str, trait_name: &str, type_name: &str, gating: Gating) -> ImplRecord {
    ImplRecord {
        file: file.to_owned(),
        trait_name: trait_name.to_owned(),
        type_name: type_name.to_owned(),
        gating,
    }
}

/// The fixture baseline's JSON with one substring replaced, parsed.
fn fixture_variant(from: &str, to: &str) -> Result<Baseline, String> {
    if !FIXTURE_BASELINE.contains(from) {
        return Err(format!("the fixture holds no `{from}`"));
    }
    parse_baseline(&FIXTURE_BASELINE.replacen(from, to, 1))
}

#[test]
fn ratchet_passes_the_baseline_against_itself() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    assert!(compare(&baseline, &baseline.inventory).is_ok());
    Ok(())
}

#[test]
fn ratchet_fails_one_more_production_impl() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.impls.insert(
        fixture_record("d.rs", "Storage", "SecureVault", Gating::Production),
        1,
    );
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}

#[test]
fn ratchet_fails_a_count_preserving_swap() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.impls.remove(&fixture_record(
        "a.rs",
        "Storage",
        "SqliteStorage",
        Gating::Production,
    ));
    scanned.impls.insert(
        fixture_record("a.rs", "Storage", "SecureVault", Gating::Production),
        1,
    );
    assert_eq!(scanned.impls.len(), baseline.inventory.impls.len());
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}

#[test]
fn ratchet_fails_a_gating_flip_to_production() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    let gated = fixture_record(
        "c.rs",
        "KeyCustody",
        "InMemoryKeyCustody",
        Gating::TestingGated,
    );
    scanned.impls.remove(&gated);
    scanned.impls.insert(
        ImplRecord {
            gating: Gating::Production,
            ..gated
        },
        1,
    );
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}

#[test]
fn ratchet_rejects_a_nullifier_classification_at_parse() {
    assert!(fixture_variant("\"real-backend\"", "\"nullifier\"").is_err());
}

#[test]
fn ratchet_rejects_a_missing_or_unknown_classification() {
    assert!(fixture_variant("\"classification\": \"real-backend\", ", "").is_err());
    assert!(fixture_variant("\"real-backend\"", "\"durable\"").is_err());
}

#[test]
fn ratchet_fails_one_more_line_in_each_frozen_list() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    for name in FROZEN_LISTS {
        let mut scanned = baseline.inventory.clone();
        scanned
            .frozen_lists
            .entry(name.to_owned())
            .or_default()
            .push("an-added-entry".to_owned());
        assert!(
            compare(&baseline, &scanned).is_err(),
            "an added {name} line passed"
        );
    }
    Ok(())
}

#[test]
fn ratchet_fails_a_removed_registry_name() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.registry.retain(|name| name != "KeyCustody");
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}
