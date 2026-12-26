//! The leaf checks take no capability (§9.7.1, "No member reads a node, a
//! resolver cache or its own clock for a leaf check in the context";
//! SCP-402 criteria 1 and 2).
//!
//! The check parses each file that defines a leaf check with `syn`. In every
//! public function's signature, and in every field of every struct those
//! files define (the inputs the functions take), it reads each path segment
//! of each type, `dyn` and `impl` bounds and generic arguments included,
//! and refuses a segment whose name contains one of [`FORBIDDEN`]. The
//! positive control parses a copy of `leaf_standing`'s signature with a
//! `&dyn Clock` parameter and expects a refusal.

use syn::visit::Visit;

use super::TestResult;

/// The module's directory.
const DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/context/key_positions");

/// The files that define a leaf check or one of its inputs.
const FILES: [&str; 1] = ["standing.rs"];

/// Name fragments of the capabilities a leaf check must not take: a
/// resolver, an identity backend, a clock, a relay, a transport or a node
/// client.
const FORBIDDEN: [&str; 8] = [
    "Resolver",
    "IdentityBackend",
    "Clock",
    "SystemTime",
    "Instant",
    "Relay",
    "Transport",
    "NodeClient",
];

/// The type path segments a visited type names that contain a fragment of
/// [`FORBIDDEN`].
#[derive(Default)]
struct Capabilities {
    refused: Vec<String>,
}

impl<'ast> Visit<'ast> for Capabilities {
    fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
        let name = segment.ident.to_string();
        if FORBIDDEN.iter().any(|fragment| name.contains(fragment)) {
            self.refused.push(name);
        }
        syn::visit::visit_path_segment(self, segment);
    }
}

/// Every forbidden segment in the public signatures and struct fields of
/// `source`, labelled by the item it sits in.
fn refusals(source: &str) -> TestResult<Vec<String>> {
    let file = syn::parse_file(source)?;
    let mut refused = Vec::new();
    let mut signature = |label: String, sig: &syn::Signature| {
        let mut capabilities = Capabilities::default();
        for input in &sig.inputs {
            capabilities.visit_fn_arg(input);
        }
        capabilities.visit_return_type(&sig.output);
        capabilities.visit_generics(&sig.generics);
        refused.extend(
            capabilities
                .refused
                .into_iter()
                .map(|name| format!("{label}: {name}")),
        );
    };
    let mut fields = Vec::new();
    for item in &file.items {
        match item {
            syn::Item::Fn(item) if matches!(item.vis, syn::Visibility::Public(_)) => {
                signature(item.sig.ident.to_string(), &item.sig);
            }
            syn::Item::Impl(block) => {
                for inner in &block.items {
                    if let syn::ImplItem::Fn(method) = inner
                        && matches!(method.vis, syn::Visibility::Public(_))
                    {
                        signature(method.sig.ident.to_string(), &method.sig);
                    }
                }
            }
            syn::Item::Struct(item) => {
                fields.push((item.ident.to_string(), item.fields.clone()));
            }
            syn::Item::Enum(item) => {
                for variant in &item.variants {
                    fields.push((
                        format!("{}::{}", item.ident, variant.ident),
                        variant.fields.clone(),
                    ));
                }
            }
            _ => {}
        }
    }
    for (label, item_fields) in fields {
        let mut capabilities = Capabilities::default();
        capabilities.visit_fields(&item_fields);
        refused.extend(
            capabilities
                .refused
                .into_iter()
                .map(|name| format!("{label}: {name}")),
        );
    }
    Ok(refused)
}

#[test]
fn no_leaf_check_takes_a_resolver_clock_relay_or_node_client() -> TestResult {
    let mut checked_functions = 0;
    for name in FILES {
        let source = std::fs::read_to_string(format!("{DIRECTORY}/{name}"))?;
        assert_eq!(refusals(&source)?, Vec::<String>::new(), "{name}");
        checked_functions += source.matches("pub fn ").count();
    }
    assert!(
        checked_functions >= FILES.len() * 2,
        "only {checked_functions} public functions were read"
    );
    Ok(())
}

/// The positive control: a copy of `leaf_standing` with a clock parameter,
/// a copy of `installing_sequence` with a resolver in an `impl` bound, and
/// an input struct carrying a node client are each refused.
#[test]
fn a_leaf_check_with_a_clock_parameter_is_refused() -> TestResult {
    let clock = "impl KeyPositions { pub fn leaf_standing(&self, key: AttestedKey<'_>, \
                 tree: &EpochTree, clock: &dyn Clock) -> LeafStanding { todo!() } }";
    assert_eq!(refusals(clock)?, ["leaf_standing: Clock"]);
    let resolver = "pub fn installing_sequence(chain: &ValidatedChain, \
                    resolver: impl Fn() -> Box<dyn KeyResolver>) -> Option<u64> { None }";
    assert_eq!(refusals(resolver)?, ["installing_sequence: KeyResolver"]);
    let field = "pub struct AttestedKey<'a> { pub nodes: &'a scp_node::NodeClient }";
    assert_eq!(refusals(field)?, ["AttestedKey: NodeClient"]);
    Ok(())
}
