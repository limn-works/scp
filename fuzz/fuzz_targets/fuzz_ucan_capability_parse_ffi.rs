#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! Outlet capability-stem parser fuzz target (Tier 2, boundary B3).
//!
//! A capability string reaches `Capability::new` from untrusted input at
//! every FFI bridge: a UCAN's granted capabilities, a context's ceiling, and
//! the scoped-capability check each bridge exports (PyO3
//! `py_check_scoped_capability`, napi `checkScopedCapability`, UniFFI
//! `sandbox_check_capability`). Each of those checks grants a required
//! capability when `CapabilityCeiling::new(granted).contains(&required)`
//! holds over the strings `Capability::new` parses. `05-contexts.md`
//! §5.4.2.1 makes `Capability::new` the single canonical parser and requires
//! bridge and SDK parsers to apply its two-step algorithm identically.
//!
//! Invariants:
//! - I1: `Capability::new` does not panic on any UTF-8 input.
//! - Bridge verdict: a holder of exactly the input string is granted it iff
//!   the string parses, so the scoped-capability check of every bridge
//!   accepts and rejects what the parser accepts and rejects.
//! - Grammar: for an input that starts with `outlet_query:`, `outlet_call:`,
//!   or the display aliases `outlet:query:` and `outlet:call:`, the parse
//!   result equals the §5.4.2.1 two-step algorithm written out below from
//!   the spec text: a suffix of `*` names the wildcard, a suffix matching
//!   `^[a-z0-9_-]{1,128}$` names one outlet, and every other suffix fails.
//! - Spelling: the wire stem and its display alias parse one suffix alike.
//! - Hard break: no `outlet:invoke:`, `outlet_invoke:`, `tool:invoke:`, or
//!   `tool_invoke:` input parses (§5.4.2.1, last paragraph).
//! - Round trip: an outlet capability re-parses from its display form and
//!   from its UCAN wire form to itself.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::roles::{Capability, CapabilityCeiling};

/// The §5.4.2.1 stems: each wire spelling, its display alias, and whether it
/// names the Query family.
const STEMS: [(&str, &str, bool); 2] = [
    ("outlet_query:", "outlet:query:", true),
    ("outlet_call:", "outlet:call:", false),
];

/// The outlet-id bound of §5.4.2.1 step 2, `^[a-z0-9_-]{1,128}$`, in bytes.
const MAX_SUFFIX_BYTES: usize = 128;

/// §5.4.2.1 step 2, written from the spec text and not from the parser.
fn spec_parse(suffix: &str, query: bool) -> Option<Capability> {
    if suffix == "*" {
        return Some(if query {
            Capability::OutletQueryAll
        } else {
            Capability::OutletCallAll
        });
    }
    let valid = (1..=MAX_SUFFIX_BYTES).contains(&suffix.len())
        && suffix
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
    valid.then(|| {
        if query {
            Capability::OutletQuery(suffix.to_owned())
        } else {
            Capability::OutletCall(suffix.to_owned())
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let parsed = Capability::new(input);

    // The scoped-capability check every bridge exports grants the required
    // capability to a holder of exactly the input string iff it parses.
    let granted = parsed.iter().cloned();
    let bridge_grants = parsed
        .as_ref()
        .is_some_and(|required| CapabilityCeiling::new(granted).contains(required));
    assert_eq!(
        bridge_grants,
        parsed.is_some(),
        "scoped-capability verdict differs from the parser for {input:?}"
    );

    for prefix in [
        "outlet:invoke:",
        "outlet_invoke:",
        "tool:invoke:",
        "tool_invoke:",
    ] {
        if input.starts_with(prefix) {
            assert_eq!(parsed, None, "hard-break stem parsed: {input:?}");
        }
    }

    for (wire, display, query) in STEMS {
        for (spelling, other) in [(wire, display), (display, wire)] {
            let Some(suffix) = input.strip_prefix(spelling) else {
                continue;
            };
            assert_eq!(
                parsed,
                spec_parse(suffix, query),
                "parser and §5.4.2.1 disagree on {input:?}"
            );
            assert_eq!(
                parsed,
                Capability::new(format!("{other}{suffix}")),
                "{spelling:?} and {other:?} parse the suffix {suffix:?} differently"
            );
        }
    }

    if let Some(capability) = &parsed
        && matches!(
            capability,
            Capability::OutletQuery(_)
                | Capability::OutletQueryAll
                | Capability::OutletCall(_)
                | Capability::OutletCallAll
        )
    {
        assert_eq!(
            Capability::new(capability.to_string()).as_ref(),
            Some(capability),
            "display form does not re-parse for {input:?}"
        );
        assert_eq!(
            Capability::new(capability.ucan_capability_name()).as_ref(),
            Some(capability),
            "UCAN wire form does not re-parse for {input:?}"
        );
    }
});
