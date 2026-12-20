//! AC1 test 20: `apply_commit` reads no outside source. Its signature and the
//! fields of its input name no resolver, identity backend, clock, relay,
//! transport or node client, so a verdict depends only on the Commit's bytes,
//! the sending-epoch tree and the positions (§9.7.1;
//! `07-trust-validation-and-capabilities.md` §7.3.1.1 "Receiver processing":
//! "No step reads a relay, a resolver, or a member's own key-event-log
//! view").

use syn::visit::Visit;

use super::TestResult;

const APPLY: &str = include_str!("../apply.rs");
const MOD: &str = include_str!("../mod.rs");

/// The type names whose presence would let a verdict read an outside source.
const OUTSIDE_SOURCES: [&str; 6] = [
    "Resolver",
    "IdentityBackend",
    "Clock",
    "Relay",
    "Transport",
    "NodeClient",
];

/// Every identifier inside the types it visits.
#[derive(Default)]
struct TypeNames(Vec<String>);

impl<'ast> Visit<'ast> for TypeNames {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.0.push(ident.to_string());
    }
}

/// The outside-source names that `apply_commit`'s parameters in `apply`,
/// or the fields of `KeyPositionCommit` in `module`, carry.
fn outside_sources(apply: &str, module: &str) -> TestResult<Vec<String>> {
    let mut names = TypeNames::default();
    let apply = syn::parse_file(apply)?;
    let mut found = false;
    for item in &apply.items {
        let syn::Item::Impl(block) = item else {
            continue;
        };
        for impl_item in &block.items {
            let syn::ImplItem::Fn(function) = impl_item else {
                continue;
            };
            if function.sig.ident != "apply_commit" {
                continue;
            }
            found = true;
            for input in &function.sig.inputs {
                if let syn::FnArg::Typed(typed) = input {
                    names.visit_type(&typed.ty);
                }
            }
        }
    }
    if !found {
        return Err("apply.rs defines no apply_commit".into());
    }
    let module = syn::parse_file(module)?;
    let input = module
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Struct(item) if item.ident == "KeyPositionCommit" => Some(item),
            _ => None,
        })
        .ok_or("mod.rs defines no KeyPositionCommit")?;
    for field in &input.fields {
        names.visit_type(&field.ty);
    }
    Ok(names
        .0
        .into_iter()
        .filter(|name| OUTSIDE_SOURCES.iter().any(|source| name.contains(source)))
        .collect())
}

#[test]
fn advance_verifier_reads_no_outside_source() -> TestResult {
    assert_eq!(outside_sources(APPLY, MOD)?, Vec::<String>::new());
    Ok(())
}

/// The check fails on a copy whose `apply_commit` takes a clock, and on one
/// whose input carries a resolver.
#[test]
fn advance_verifier_check_fails_on_a_clock_parameter() -> TestResult {
    let with_clock = APPLY.replacen(
        "input: KeyPositionCommit<'_>,",
        "input: KeyPositionCommit<'_>,\n        clock: &dyn Clock,",
        1,
    );
    assert_ne!(with_clock, APPLY, "the copy adds the parameter");
    assert_eq!(outside_sources(&with_clock, MOD)?, vec!["Clock".to_owned()]);
    let with_resolver = MOD.replacen(
        "pub advances: &'a [Vec<u8>],",
        "pub advances: &'a [Vec<u8>],\n    pub resolver: &'a dyn KelResolver,",
        1,
    );
    assert_ne!(with_resolver, MOD, "the copy adds the field");
    assert_eq!(
        outside_sources(APPLY, &with_resolver)?,
        vec!["KelResolver".to_owned()]
    );
    Ok(())
}
