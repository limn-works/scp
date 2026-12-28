//! A caller outside `scp-protocol` stating an invocation-guard verdict
//! (`07-trust-validation-and-capabilities.md` §7.3.8 "The invocation guard").
//!
//! A verdict literal does not build: the `compile_fail,E0603` doctest on
//! `evaluate_all_layers` writes `CounterVerdict(())`, and the
//! `compile_fail,E0451` doctests on `PresentedCaveats` and `StreamCaveats`
//! write their fields. `cargo nextest` runs no doctest, so this file holds
//! the positive control: the caveats a caller obtains from the token's own
//! verdicts build, and the guard evaluates them.

use scp_did::DID;
use scp_protocol::context::outlets::guard::{
    CounterVerdict, GuardInput, GuardLayer, Invocation, StreamCaveats, ValueVerdict,
    evaluate_all_layers,
};
use scp_protocol::economy::types::Amount;
use scp_protocol::trust::caveats::{InvocationCaveatBinding, InvocationCaveats};

/// A value verdict from `ValueVerdict::check` and the presented caveats
/// `CounterVerdict::consume_on` builds from it reach the guard through the
/// unary Prepare-B constructor, and `StreamCaveats::reserved_at_open` through
/// the streaming one; a refused value caveat is the guard's denial on both.
#[test]
fn evaluator_verdicts_reach_the_guard() -> Result<(), scp_protocol::crypto::ucan::UcanError> {
    let invoker = DID("did:dht:z6MkGuardVerdictInvoker".to_owned());
    let mut caveats = InvocationCaveats::empty();
    caveats.allowed_target_dids = Some(vec![DID("did:dht:z6MkAllowedTarget".to_owned())]);
    // The binding's one constructor, over a token whose `nb` carries the
    // caveats; its fields are private (the `compile_fail,E0451` doctest on
    // `InvocationCaveatBinding`).
    let token = scp_protocol::crypto::ucan::UcanToken {
        header: scp_protocol::crypto::ucan::UcanHeader::new(),
        payload: scp_protocol::crypto::ucan::UcanPayload {
            iss: "did:dht:z6MkGuardVerdictIssuer".to_owned(),
            aud: invoker.0.clone(),
            exp: u64::MAX,
            nbf: None,
            nnc: "guard-verdict".to_owned(),
            att: Vec::new(),
            prf: Vec::new(),
            fct: None,
            nb: Some(caveats),
        },
        signature: Vec::new(),
        encoded: "guard-verdict-token".to_owned(),
    };
    let binding = InvocationCaveatBinding::of_token(
        &token,
        &scp_protocol::crypto::ucan::validate::InMemoryProofResolver::new(),
    )?;
    let input = serde_json::json!({});
    let call = Invocation {
        now_secs: 0,
        invoker: &invoker,
        input: &input,
        cost: Amount::new(0),
    };
    let records = scp_protocol::trust::caveat_counters::CaveatCounterLedger::default();
    for (target, admits) in [
        ("did:dht:z6MkAllowedTarget", true),
        ("did:dht:z6MkOtherTarget", false),
    ] {
        let target = DID(target.to_owned());
        let expected = if admits {
            Ok(())
        } else {
            Err(GuardLayer::CaveatValue)
        };
        let (presented, staged) = CounterVerdict::consume_on(
            ValueVerdict::check(&binding, call, None, Some(&target)),
            &records,
        );
        assert!(
            staged.is_none(),
            "no counter-bearing caveat stages no record"
        );
        let unary = evaluate_all_layers(&GuardInput::prepare_b_unary(
            call,
            Some(presented),
            None,
            None,
        ));
        assert_eq!(
            unary.map_err(|d| d.layer),
            expected,
            "unary, target {target:?}"
        );
        let stream = evaluate_all_layers(&GuardInput::prepare_b_stream(
            call,
            Some(StreamCaveats::reserved_at_open(ValueVerdict::check(
                &binding,
                call,
                None,
                Some(&target),
            ))),
            None,
            None,
        ));
        assert_eq!(
            stream.map_err(|d| d.layer),
            expected,
            "stream, target {target:?}"
        );
    }
    Ok(())
}
