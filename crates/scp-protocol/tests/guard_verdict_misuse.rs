//! A caller outside `scp-protocol` stating an invocation-guard verdict
//! (`07-trust-validation-and-capabilities.md` §7.3.8 "The invocation guard").
//!
//! A verdict literal does not build: the `compile_fail,E0603` doctest on
//! `evaluate_all_layers` writes `CounterVerdict(())`. `cargo nextest` runs no
//! doctest, so this file holds the positive control: the verdicts a caller
//! obtains from their evaluators build, and the guard evaluates them.

use scp_did::DID;
use scp_protocol::context::outlets::guard::{
    CaveatLayer, CounterVerdict, EconomyLayer, GuardInput, GuardLayer, InboundLayer, OutboundLayer,
    ValueVerdict, evaluate_all_layers,
};
use scp_protocol::economy::types::Amount;
use scp_protocol::trust::caveats::InvocationCaveats;

/// A value verdict from `ValueVerdict::check` and a counter verdict from
/// `CounterVerdict::consume_on` reach the guard; a refused value caveat is the
/// guard's denial.
#[test]
fn evaluator_verdicts_reach_the_guard() {
    let invoker = DID("did:dht:z6MkGuardVerdictInvoker".to_owned());
    let mut caveats = InvocationCaveats::empty();
    caveats.allowed_target_dids = Some(vec![DID("did:dht:z6MkAllowedTarget".to_owned())]);
    let input = serde_json::json!({});
    let cost = Amount::new(0);
    for (target, admits) in [
        ("did:dht:z6MkAllowedTarget", true),
        ("did:dht:z6MkOtherTarget", false),
    ] {
        let target = DID(target.to_owned());
        let value = ValueVerdict::check(&caveats, &input, cost, None, Some(&target));
        let (counters, _) = CounterVerdict::consume_on(
            &std::collections::HashMap::new(),
            "cid-guard-verdict",
            &caveats,
            &[],
            cost,
            0,
        );
        let verdict = evaluate_all_layers(&GuardInput {
            now_secs: 0,
            invoker: &invoker,
            input: &input,
            cost,
            caveats: CaveatLayer::presented(&caveats, value, counters),
            outbound: OutboundLayer::enforced_by_caller(),
            inbound: InboundLayer::carried(None, None),
            economy: EconomyLayer::charged_by_caller(),
        });
        assert_eq!(
            verdict.map_err(|denial| denial.layer),
            if admits {
                Ok(())
            } else {
                Err(GuardLayer::CaveatValue)
            },
            "target {target:?}"
        );
    }
}
