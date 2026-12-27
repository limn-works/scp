#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! Outlet capability-stem parser fuzz target (Tier 2, boundary B3).
//!
//! `Capability::new` is the single canonical parser of `05-contexts.md`
//! §5.4.2.1, and capability strings reach it from untrusted UCANs and
//! ceilings. This target calls no bridge: the bridges' agreement with the
//! parser rests on the bridge parity harness
//! (`bindings/python/tests/bridge_parity`, op `outlet_capability_parse`).
//!
//! Oracle: [`reference_parse`], a reading of §5.4.2.1 written in this file
//! from the spec text and independent of `Capability::new`'s code, decides
//! for every input whether it names an outlet capability and, if so, its
//! family (query or call) and its outlet id or the wildcard. The target
//! compares `Capability::new` with it on every input.
//!
//! Invariants:
//! - I1: `Capability::new` does not panic on any UTF-8 input.
//! - Oracle: `Capability::new` yields an outlet capability exactly when the
//!   reference reading names one, and then the same one; when the reference
//!   reading rejects an input, `Capability::new` fails.
//! - Round trip: any capability `Capability::new` yields parses back from
//!   its display form to itself.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::roles::Capability;

/// What §5.4.2.1 makes of one input string.
#[derive(Debug, PartialEq, Eq)]
enum Reference {
    /// An outlet capability: the query family or the call family, and one
    /// outlet id or `None` for the wildcard.
    Outlet {
        query: bool,
        outlet_id: Option<String>,
    },
    /// A parse failure.
    Rejected,
    /// The input starts with no outlet stem, so step 1 admits it as neither
    /// stem and §5.4.2.1 decides nothing further about it.
    NotAStem,
}

/// The two stems of §5.4.2.1 step 1 in their wire form, and the display
/// aliases the spec's last paragraph says round-trip through the parser.
const STEMS: [(&str, bool); 4] = [
    ("outlet_query:", true),
    ("outlet_call:", false),
    ("outlet:query:", true),
    ("outlet:call:", false),
];

/// The pre-rename stems and names the last paragraph of §5.4.2.1, with
/// SCP-OUT-014's deletion of the invoke stem, hard-rejects.
const HARD_REJECTED_PREFIXES: [&str; 4] = [
    "outlet:invoke:",
    "outlet_invoke:",
    "tool:invoke:",
    "tool_invoke:",
];
const HARD_REJECTED_NAMES: [&str; 2] = ["tool:register", "tool:interface"];

/// The outlet-id bound of §5.4.2.1 step 2, `^[a-z0-9_-]{1,128}$`, in bytes.
const MAX_OUTLET_ID_BYTES: usize = 128;

fn reference_parse(input: &str) -> Reference {
    if HARD_REJECTED_PREFIXES.iter().any(|p| input.starts_with(p))
        || HARD_REJECTED_NAMES.contains(&input)
    {
        return Reference::Rejected;
    }
    // Step 1: a literal, case-sensitive byte match of the stem.
    let Some((suffix, query)) = STEMS
        .iter()
        .find_map(|(stem, query)| input.strip_prefix(stem).map(|s| (s, *query)))
    else {
        return Reference::NotAStem;
    };
    // Step 2: the whole suffix is `*` or one outlet id.
    if suffix == "*" {
        return Reference::Outlet {
            query,
            outlet_id: None,
        };
    }
    let is_outlet_id = (1..=MAX_OUTLET_ID_BYTES).contains(&suffix.len())
        && suffix
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
    if is_outlet_id {
        Reference::Outlet {
            query,
            outlet_id: Some(suffix.to_owned()),
        }
    } else {
        Reference::Rejected
    }
}

fn as_outlet(capability: &Capability) -> Option<(bool, Option<&str>)> {
    match capability {
        Capability::OutletQuery(id) => Some((true, Some(id))),
        Capability::OutletQueryAll => Some((true, None)),
        Capability::OutletCall(id) => Some((false, Some(id))),
        Capability::OutletCallAll => Some((false, None)),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let parsed = Capability::new(input);

    match reference_parse(input) {
        Reference::Outlet { query, outlet_id } => {
            let got = parsed.as_ref().and_then(as_outlet);
            assert_eq!(
                got,
                Some((query, outlet_id.as_deref())),
                "§5.4.2.1 names an outlet capability for {input:?}; the parser gave {parsed:?}"
            );
        }
        Reference::Rejected => {
            assert_eq!(parsed, None, "§5.4.2.1 rejects {input:?}");
        }
        Reference::NotAStem => {
            assert_eq!(
                parsed.as_ref().and_then(as_outlet),
                None,
                "{input:?} has no outlet stem but parsed as {parsed:?}"
            );
        }
    }

    if let Some(capability) = &parsed {
        assert_eq!(
            Capability::new(capability.to_string()).as_ref(),
            Some(capability),
            "display form of {capability:?} does not re-parse to it"
        );
    }
});
