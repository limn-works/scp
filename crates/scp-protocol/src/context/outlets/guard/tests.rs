#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::crypto::ucan::spending::SpendingCapability;
use crate::crypto::ucan::{UcanHeader, UcanPayload};
use crate::economy::types::CurrencyCode;
use serde_json::json;

const NOW: u64 = 1_700_000_000;

fn invoker() -> DID {
    DID("did:example:invoker".to_owned())
}

/// A spending UCAN whose capability covers up to 1000 per action.
fn spending_token() -> UcanToken {
    let cap = SpendingCapability {
        max_per_action: Amount::new(1000),
        max_total: Amount::new(10_000),
        currency: CurrencyCode::from_code("USD").unwrap(),
        time_window: std::time::Duration::from_hours(24),
        allowed_adapters: Vec::new(),
    };
    UcanToken {
        header: UcanHeader::new(),
        payload: UcanPayload {
            iss: "did:example:human".to_owned(),
            aud: "did:example:invoker".to_owned(),
            exp: NOW + 3600,
            nbf: None,
            nnc: "1699999000000-aabbccdd11223344".to_owned(),
            att: vec![],
            prf: vec![],
            fct: Some(json!({ "spending_capability": cap.to_fact_value().unwrap() })),
            nb: None,
        },
        signature: vec![0u8; 64],
        encoded: String::new(),
    }
}

fn funded_budget(amount: u64) -> MemberBudgetTracker {
    let mut budget = MemberBudgetTracker::new();
    budget.grant(&invoker(), Amount::new(amount));
    budget
}

fn admitting_caveat(caveats: &InvocationCaveats) -> CaveatLayer<'_> {
    CaveatLayer::presented(caveats, Ok(()), CounterVerdict(CounterState::Admit))
}

fn open_windows() -> RateVerdict {
    RateVerdict::for_guard_test(Ok(()))
}

/// The layers of a guard input that admits by default: a default outbound
/// policy with open windows, an inbound policy with an empty role set, a
/// spending UCAN covering the cost and a budget of 100.
struct Fixture {
    who: DID,
    outbound: OutboundPolicy,
    inbound: InboundPolicy,
    token: UcanToken,
    budget: MemberBudgetTracker,
}

impl Fixture {
    fn new() -> Self {
        Self {
            who: invoker(),
            outbound: OutboundPolicy::default(),
            inbound: InboundPolicy::default(),
            token: spending_token(),
            budget: funded_budget(100),
        }
    }

    /// A paid (cost 5) guard input carrying every layer.
    fn input<'a>(
        &'a self,
        request: &'a serde_json::Value,
        caveats: CaveatLayer<'a>,
        role: Option<&'a str>,
        with_spending_ucan: bool,
    ) -> GuardInput<'a> {
        GuardInput {
            now_secs: NOW,
            invoker: &self.who,
            input: request,
            cost: Amount::new(5),
            caveats,
            outbound: OutboundLayer::carried(Some(&self.outbound), open_windows()),
            inbound: InboundLayer::carried(Some(&self.inbound), role),
            economy: EconomyLayer::carried(with_spending_ucan.then_some(&self.token), &self.budget),
        }
    }
}

#[test]
fn guard_outbound_denies_after_caveat_admits() {
    let mut fx = Fixture::new();
    fx.outbound.allowed_callers = vec![DID("did:example:someone-else".to_owned())];
    let request = json!({ "q": "x" });
    let caveats = InvocationCaveats::empty();
    let denial = evaluate_all_layers(&fx.input(&request, admitting_caveat(&caveats), None, true))
        .expect_err("an invoker outside allowed_callers must be denied");
    assert_eq!(denial.layer, GuardLayer::Outbound);
    assert!(
        matches!(denial.detail, GuardDetail::CallerNotAllowed),
        "{denial}"
    );
}

#[test]
fn guard_inbound_denies_after_outbound_admits() {
    let mut fx = Fixture::new();
    fx.inbound.allowed_source_roles = vec!["admin".to_owned()];
    let request = json!({ "q": "x" });
    let caveats = InvocationCaveats::empty();
    let denial =
        evaluate_all_layers(&fx.input(&request, admitting_caveat(&caveats), Some("member"), true))
            .expect_err("a role outside allowed_source_roles must be denied");
    assert_eq!(denial.layer, GuardLayer::Inbound);
    assert!(
        matches!(&denial.detail, GuardDetail::SourceRoleNotAllowed { role } if role.as_deref() == Some("member")),
        "{denial}"
    );
}

#[test]
fn guard_spending_denies_after_policies_admit() {
    let fx = Fixture::new();
    let request = json!({ "q": "x" });
    let caveats = InvocationCaveats::empty();
    // A paid invocation (cost 5) with no spending UCAN.
    let denial = evaluate_all_layers(&fx.input(&request, admitting_caveat(&caveats), None, false))
        .expect_err("a paid invocation without a spending UCAN must be denied");
    assert_eq!(denial.layer, GuardLayer::Spending);
    assert!(
        matches!(
            denial.detail,
            GuardDetail::Spending(SpendingError::SpendingCapabilityRequired(_))
        ),
        "{denial}"
    );
}

#[test]
fn guard_budget_denies_last() {
    let mut fx = Fixture::new();
    // The spending capability covers the cost; the member has only 3 left.
    fx.budget = funded_budget(3);
    let request = json!({ "q": "x" });
    let caveats = InvocationCaveats::empty();
    let denial = evaluate_all_layers(&fx.input(&request, admitting_caveat(&caveats), None, true))
        .expect_err("a cost above the remaining budget must be denied");
    assert_eq!(denial.layer, GuardLayer::MemberBudget);
    assert!(
        matches!(
            denial.detail,
            GuardDetail::Budget(BudgetError::BudgetExceeded { .. })
        ),
        "{denial}"
    );
}

#[test]
fn guard_all_admit_is_ok() {
    let fx = Fixture::new();
    let request = json!({ "q": "x" });
    let caveats = InvocationCaveats::empty();
    evaluate_all_layers(&fx.input(&request, admitting_caveat(&caveats), None, true))
        .expect("every layer admits, so the guard admits");
    // Pure: the guard consumed no budget.
    assert_eq!(fx.budget.remaining(&fx.who), Amount::new(100));
}

#[test]
fn guard_unserializable_input_is_denied() {
    let fx = Fixture::new();
    // 2^53 + 1 is outside I-JSON, so the input has no canonical encoding.
    let request = json!({ "q": 9_007_199_254_740_993_u64 });
    let denial =
        evaluate_all_layers(&fx.input(&request, CaveatLayer::none_presented(), None, true))
            .expect_err(
                "an input with no canonical encoding must be denied, never measured as 0 bytes",
            );
    assert_eq!(denial.layer, GuardLayer::Outbound);
    assert!(
        matches!(denial.detail, GuardDetail::PayloadUnencodable(_)),
        "{denial}"
    );
}

#[test]
fn guard_measures_payload_on_canonical_bytes() {
    let mut fx = Fixture::new();
    fx.outbound.max_payload_bytes = 16;
    // `{"q":"abcdefgh"}` is 16 canonical bytes; one more character is 17.
    let at_limit = json!({ "q": "abcdefgh" });
    evaluate_all_layers(&fx.input(&at_limit, CaveatLayer::none_presented(), None, true))
        .expect("16 canonical bytes fit a 16-byte limit");
    let over = json!({ "q": "abcdefghi" });
    let denial = evaluate_all_layers(&fx.input(&over, CaveatLayer::none_presented(), None, true))
        .expect_err("17 canonical bytes exceed a 16-byte limit");
    assert_eq!(denial.layer, GuardLayer::Outbound);
    assert!(
        matches!(
            denial.detail,
            GuardDetail::PayloadTooLarge {
                actual: 17,
                max: 16
            }
        ),
        "{denial}"
    );
}

#[test]
fn guard_caveat_layers_run_first_and_in_order() {
    let mut fx = Fixture::new();
    // Every later layer also denies: the first denial must win.
    fx.outbound.allowed_callers = vec![DID("did:example:someone-else".to_owned())];
    fx.budget = MemberBudgetTracker::new();
    let request = json!({ "q": "x" });
    let schema_failure = || {
        Err(CheckInvocationError::InputSchemaViolation {
            message: "q".to_owned(),
        })
    };
    let exhausted = || {
        CounterVerdict(CounterState::Exhausted(
            crate::trust::caveat_counters::CounterExhausted::MaxCalls {
                would_be: 2,
                cap: 1,
            },
        ))
    };

    let expired = InvocationCaveats {
        valid_until: Some(NOW - 1),
        ..InvocationCaveats::empty()
    };
    let guard = CaveatLayer::presented(&expired, schema_failure(), exhausted());
    let denial = evaluate_all_layers(&fx.input(&request, guard, None, false))
        .expect_err("an expired time-box denies");
    assert_eq!(denial.layer, GuardLayer::CaveatTimeBox);

    let open = InvocationCaveats::empty();
    let guard = CaveatLayer::presented(&open, schema_failure(), exhausted());
    let denial = evaluate_all_layers(&fx.input(&request, guard, None, false))
        .expect_err("a value-caveat failure denies");
    assert_eq!(denial.layer, GuardLayer::CaveatValue);

    let guard = CaveatLayer::presented(&open, Ok(()), exhausted());
    let denial = evaluate_all_layers(&fx.input(&request, guard, None, false))
        .expect_err("an exhausted counter denies");
    assert_eq!(denial.layer, GuardLayer::CaveatCounter);
    assert!(
        matches!(
            denial.detail,
            GuardDetail::CounterExhausted(CaveatKind::MaxCalls)
        ),
        "{denial}"
    );
}

#[test]
fn guard_rate_verdicts_deny_in_the_outbound_layer() {
    let who = invoker();
    let request = json!({ "q": "x" });
    let policy = OutboundPolicy::default();
    for (rate, interface) in [
        (
            Err(RateExhausted::Interface {
                retry_after_secs: 7,
            }),
            true,
        ),
        (
            Err(RateExhausted::Caller {
                retry_after_secs: 9,
            }),
            false,
        ),
    ] {
        let denial = evaluate_all_layers(&GuardInput {
            now_secs: NOW,
            invoker: &who,
            input: &request,
            cost: Amount::new(0),
            caveats: CaveatLayer::none_presented(),
            outbound: OutboundLayer::carried(Some(&policy), RateVerdict::for_guard_test(rate)),
            inbound: InboundLayer::enforced_by_target(),
            economy: EconomyLayer::charged_from_stream_escrow(),
        })
        .expect_err("an exhausted window denies");
        assert_eq!(denial.layer, GuardLayer::Outbound);
        match denial.detail {
            GuardDetail::InterfaceRateLimited { retry_after_secs } => {
                assert!(interface);
                assert_eq!(retry_after_secs, 7);
            }
            GuardDetail::CallerRateLimited { retry_after_secs } => {
                assert!(!interface);
                assert_eq!(retry_after_secs, 9);
            }
            other => panic!("expected a rate-limit detail, got {other}"),
        }
    }
}

#[test]
fn guard_inbound_refuses_whenever_a_spending_ucan_is_required() {
    let who = invoker();
    let request = json!({ "q": "x" });
    let policy = InboundPolicy {
        require_spending_ucan: true,
        ..InboundPolicy::default()
    };
    let denial = evaluate_all_layers(&GuardInput {
        now_secs: NOW,
        invoker: &who,
        input: &request,
        cost: Amount::new(0),
        caveats: CaveatLayer::none_presented(),
        outbound: OutboundLayer::enforced_by_caller(),
        inbound: InboundLayer::carried(Some(&policy), Some("member")),
        economy: EconomyLayer::charged_by_caller(),
    })
    .expect_err("the saga carries no spending capability, so the flag always denies");
    assert_eq!(denial.layer, GuardLayer::Inbound);
    assert!(
        matches!(denial.detail, GuardDetail::SpendingProofRequired),
        "{denial}"
    );
}

#[test]
fn guard_free_invocation_skips_the_economy_layers() {
    let who = invoker();
    let request = json!({ "q": "x" });
    let empty = MemberBudgetTracker::new();
    evaluate_all_layers(&GuardInput {
        now_secs: NOW,
        invoker: &who,
        input: &request,
        cost: Amount::new(0),
        caveats: CaveatLayer::none_presented(),
        outbound: OutboundLayer::same_context(),
        inbound: InboundLayer::same_context(),
        economy: EconomyLayer::carried(None, &empty),
    })
    .expect("a free invocation needs no spending UCAN or budget");
}

#[test]
fn response_over_max_response_bytes_is_an_inbound_denial() {
    let policy = InboundPolicy {
        max_response_bytes: 16,
        ..InboundPolicy::default()
    };
    let at_limit = [b'x'; 16];
    evaluate_response_layers(&ResponseGuardInput {
        output_jcs_len: at_limit.len(),
        inbound: Some(&policy),
        require_provenance: true,
        provenance: ResponseProvenance(ProvenanceState::Attached),
    })
    .expect("16 bytes fit a 16-byte limit");
    let over = [b'x'; 17];
    let denial = evaluate_response_layers(&ResponseGuardInput {
        output_jcs_len: over.len(),
        inbound: Some(&policy),
        require_provenance: true,
        provenance: ResponseProvenance(ProvenanceState::Missing),
    })
    .expect_err("17 bytes exceed a 16-byte limit");
    // The size layer runs before the provenance layer.
    assert_eq!(denial.layer, GuardLayer::Inbound);
    assert!(
        matches!(
            denial.detail,
            GuardDetail::ResponseTooLarge {
                actual: 17,
                max: 16
            }
        ),
        "{denial}"
    );
}

#[test]
fn response_without_provenance_is_denied_only_when_required() {
    let output = b"{}";
    let denial = evaluate_response_layers(&ResponseGuardInput {
        output_jcs_len: output.len(),
        inbound: None,
        require_provenance: true,
        provenance: ResponseProvenance(ProvenanceState::Missing),
    })
    .expect_err("an unverified receipt fails require_provenance");
    assert_eq!(denial.layer, GuardLayer::Outbound);
    assert!(
        matches!(denial.detail, GuardDetail::ProvenanceMissing),
        "{denial}"
    );

    evaluate_response_layers(&ResponseGuardInput {
        output_jcs_len: output.len(),
        inbound: None,
        require_provenance: false,
        provenance: ResponseProvenance(ProvenanceState::Missing),
    })
    .expect("require_provenance unset admits");
}

/// The counter consume takes one call and the cost from the token's record
/// copy, refuses on the kind with no capacity left, and stages nothing for a
/// chain with no counter-bearing caveat.
#[test]
fn counter_verdict_consumes_through_the_record_it_is_handed() {
    use crate::trust::caveat_counters::CaveatCounterLedger;
    use crate::trust::caveats::test_binding::binding;
    let who = invoker();
    let request = json!({});
    let call = Invocation {
        now_secs: NOW,
        invoker: &who,
        input: &request,
        cost: Amount::new(4),
    };
    let capped = binding(
        "capped",
        InvocationCaveats {
            max_calls: Some(1),
            amount_max_cumulative: Some(Amount::new(10)),
            ..InvocationCaveats::empty()
        },
        &[],
    )
    .expect("the test chain resolves");
    let cid = capped.ucan_cid().to_owned();
    let consume = |records: &CaveatCounterLedger, binding: &InvocationCaveatBinding| {
        let (presented, staged) =
            CounterVerdict::consume_on(ValueVerdict::check(binding, call, None, None), records);
        (
            presented.counters.exhausted(),
            staged.map(|staged| staged.into_parts().0),
        )
    };
    let mut records = CaveatCounterLedger::default();
    let (exhausted, staged) = consume(&records, &capped);
    assert_eq!(exhausted, None);
    assert!(records.is_empty(), "the verdict writes no record it reads");
    let staged = staged.expect("a counter-bearing caveat stages");
    let [(staged_cid, record)] = staged.records() else {
        panic!("one staged record, got {staged:?}");
    };
    assert_eq!(staged_cid, &cid);
    assert_eq!(
        (record.max_calls_used, record.amount_cumulative_used),
        (1, 4),
        "one call and the cost are consumed on the copy"
    );
    records.write(staged);

    // The record has spent its one call, so the next consume refuses on
    // `max_calls` and stages nothing.
    let (exhausted, staged) = consume(&records, &capped);
    assert_eq!(exhausted, Some(CaveatKind::MaxCalls));
    assert!(staged.is_none());

    // A record with the call left but the cumulative amount spent refuses on
    // `amount_max_cumulative`.
    let spent = CaveatCounterLedger::restore(std::collections::HashMap::from([(
        cid,
        CaveatCounters {
            amount_cumulative_used: 8,
            ..CaveatCounters::default()
        },
    )]));
    assert_eq!(
        consume(&spent, &capped).0,
        Some(CaveatKind::AmountCumulative)
    );

    // A chain with no counter-bearing caveat admits and stages nothing.
    let free = binding("free", InvocationCaveats::empty(), &[]).expect("the test chain resolves");
    let (exhausted, staged) = consume(&spent, &free);
    assert_eq!(exhausted, None);
    assert!(staged.is_none());
}

/// Spec 07 §7.3.8 "Caveat counters": an ancestor's cap bounds every token
/// delegated from it. A refusal at the ancestor stages nothing at any level,
/// so the presenting token's own counter is unchanged.
#[test]
fn counter_verdict_refusal_at_an_ancestor_stages_no_level() {
    use crate::trust::caveat_counters::CaveatCounterLedger;
    use crate::trust::caveats::test_binding::binding;
    let who = invoker();
    let request = json!({});
    let call = Invocation {
        now_secs: NOW,
        invoker: &who,
        input: &request,
        cost: Amount::new(0),
    };
    let one_call = InvocationCaveats {
        max_calls: Some(1),
        ..InvocationCaveats::empty()
    };
    let leaf =
        binding("leaf", one_call.clone(), &[("root", one_call)]).expect("the test chain resolves");
    let [root] = leaf.ancestors() else {
        panic!("the chain walk finds the capped root");
    };
    // The root's one call is spent by a sibling; this leaf's counter is fresh.
    let records = CaveatCounterLedger::restore(std::collections::HashMap::from([(
        root.ucan_cid.clone(),
        CaveatCounters {
            max_calls_used: 1,
            ..CaveatCounters::default()
        },
    )]));
    let (presented, staged) =
        CounterVerdict::consume_on(ValueVerdict::check(&leaf, call, None, None), &records);
    assert_eq!(presented.counters.exhausted(), Some(CaveatKind::MaxCalls));
    assert!(
        staged.is_none(),
        "a refusal at the root stages the leaf too"
    );
    assert!(!records.contains_key(leaf.ucan_cid()));
}

/// The unary counter consume reads the records stored under the presented
/// token's own CID and its ancestors', for the cost and time its value
/// verdict was checked for, and stages copies only for a chain with a
/// counter-bearing caveat; the stored records are untouched.
#[test]
fn consume_on_runs_on_the_record_of_the_token_it_checked() {
    use crate::trust::caveat_counters::CaveatCounterLedger;
    use crate::trust::caveats::test_binding::binding;
    let who = invoker();
    let request = json!({ "q": "x" });
    let call = Invocation {
        now_secs: NOW,
        invoker: &who,
        input: &request,
        cost: Amount::new(4),
    };
    let one_call = InvocationCaveats {
        max_calls: Some(1),
        ..InvocationCaveats::empty()
    };
    let capped = binding("capped", one_call.clone(), &[]).expect("the test chain resolves");
    let other = binding("other", one_call.clone(), &[]).expect("the test chain resolves");
    // Another token's record has a call left; the capped token's has none.
    let records = CaveatCounterLedger::restore(std::collections::HashMap::from([
        (other.ucan_cid().to_owned(), CaveatCounters::default()),
        (
            capped.ucan_cid().to_owned(),
            CaveatCounters {
                max_calls_used: 1,
                ..CaveatCounters::default()
            },
        ),
    ]));
    let (presented, staged) =
        CounterVerdict::consume_on(ValueVerdict::check(&capped, call, None, None), &records);
    assert_eq!(presented.counters.exhausted(), Some(CaveatKind::MaxCalls));
    assert!(std::ptr::eq(presented.caveats, capped.caveats()));
    assert!(staged.is_none(), "a refusal stages nothing");
    assert_eq!(records[capped.ucan_cid()].max_calls_used, 1);

    // A first call on a token with no record starts from an empty one, and
    // stages that token's record alone.
    let fresh = binding("fresh", one_call, &[]).expect("the test chain resolves");
    let (presented, staged) =
        CounterVerdict::consume_on(ValueVerdict::check(&fresh, call, None, None), &records);
    assert_eq!(presented.counters.exhausted(), None);
    let staged = staged
        .expect("a counter-bearing caveat stages")
        .into_parts()
        .0;
    let [(cid, record)] = staged.records() else {
        panic!("one staged record, got {staged:?}");
    };
    assert_eq!((cid.as_str(), record.max_calls_used), (fresh.ucan_cid(), 1));

    // No counter-bearing caveat: admits and stages nothing.
    let free = binding("free", InvocationCaveats::empty(), &[]).expect("the test chain resolves");
    let (presented, staged) =
        CounterVerdict::consume_on(ValueVerdict::check(&free, call, None, None), &records);
    assert_eq!(presented.counters.exhausted(), None);
    assert!(staged.is_none());
}

/// The forwarded length is the canonical encoding of the whole chunk
/// payload, its `@type` tag and every field included: an error's code and a
/// progress chunk's percentage count, and a progress chunk with no note is
/// not free.
#[test]
fn forwarded_chunk_length_counts_every_payload_the_caller_receives() {
    let data = ChunkPayload::Data {
        value: json!({ "a": 1 }),
    };
    // {"@type":"data","value":{"a":1}}
    assert_eq!(forwarded_chunk_jcs_len(&data).unwrap(), 32);
    let progress = ChunkPayload::Progress {
        pct: 50,
        note: Some("half".to_owned()),
    };
    // {"@type":"progress","note":"half","pct":50}
    assert_eq!(forwarded_chunk_jcs_len(&progress).unwrap(), 43);
    let silent = ChunkPayload::Progress {
        pct: 50,
        note: None,
    };
    // {"@type":"progress","pct":50}
    assert_eq!(forwarded_chunk_jcs_len(&silent).unwrap(), 29);
    let error = ChunkPayload::Error {
        code: "X".to_owned(),
        message: "boom".to_owned(),
        terminal: true,
    };
    // {"@type":"error","code":"X","message":"boom","terminal":true}
    assert_eq!(forwarded_chunk_jcs_len(&error).unwrap(), 61);
    let longer_code = ChunkPayload::Error {
        code: "XYZ".to_owned(),
        message: "boom".to_owned(),
        terminal: true,
    };
    assert_eq!(forwarded_chunk_jcs_len(&longer_code).unwrap(), 63);
    let unencodable = ChunkPayload::Data {
        value: json!(9_007_199_254_740_993_u64),
    };
    assert!(forwarded_chunk_jcs_len(&unencodable).is_err());
}

/// The variant names of a guard input's (caveats, outbound, inbound, economy)
/// layers.
fn layer_kinds(g: &GuardInput<'_>) -> (&'static str, &'static str, &'static str, &'static str) {
    (
        match &g.caveats.0 {
            CaveatLayerKind::Presented { counters, .. } => {
                if *counters == CounterVerdict::reserved_at_stream_open() {
                    "presented-reserved"
                } else {
                    "presented"
                }
            }
            CaveatLayerKind::NonePresented => "none",
            CaveatLayerKind::RunAtTarget => "at-target",
        },
        match &g.outbound.0 {
            OutboundLayerKind::Carried { .. } => "carried",
            OutboundLayerKind::SameContext => "same-context",
            OutboundLayerKind::EnforcedByCaller => "by-caller",
        },
        match &g.inbound.0 {
            InboundLayerKind::Carried { .. } => "carried",
            InboundLayerKind::SameContext => "same-context",
            InboundLayerKind::EnforcedByTarget => "by-target",
        },
        match &g.economy.0 {
            EconomyLayerKind::Carried { .. } => "carried",
            EconomyLayerKind::ChargedFromStreamEscrow => "stream-escrow",
            EconomyLayerKind::ChargedByCaller => "by-caller",
        },
    )
}

/// Each path constructor fixes the layers its path does not carry and keeps
/// the ones it carries: the variant of every layer, per path.
#[test]
fn path_constructors_fix_the_layers_their_path_does_not_carry() {
    let f = Fixture::new();
    let request = json!({ "q": "x" });
    let caveats = InvocationCaveats::empty();
    let call = Invocation {
        now_secs: NOW,
        invoker: &f.who,
        input: &request,
        cost: Amount::new(5),
    };
    let presented = || PresentedCaveats {
        caveats: &caveats,
        value: Ok(()),
        counters: CounterVerdict(CounterState::Admit),
    };
    let stream = || StreamCaveats {
        caveats: &caveats,
        value: Ok(()),
    };
    let cases = [
        (
            GuardInput::same_context_reserve(call, Some(presented()), None, &f.budget),
            ("presented", "same-context", "same-context", "carried"),
        ),
        (
            GuardInput::same_context_reserve(call, None, None, &f.budget),
            ("none", "same-context", "same-context", "carried"),
        ),
        (
            GuardInput::same_context_stream_open(call, stream()),
            (
                "presented-reserved",
                "same-context",
                "same-context",
                "stream-escrow",
            ),
        ),
        (
            GuardInput::prepare_a(call, Some(&f.outbound), open_windows(), None, &f.budget),
            ("at-target", "carried", "by-target", "carried"),
        ),
        (
            GuardInput::prepare_a_stream(call, None, open_windows()),
            ("at-target", "carried", "by-target", "stream-escrow"),
        ),
        (
            GuardInput::prepare_b_unary(call, Some(presented()), Some(&f.inbound), None),
            ("presented", "by-caller", "carried", "by-caller"),
        ),
        (
            GuardInput::prepare_b_stream(call, Some(stream()), Some(&f.inbound), None),
            (
                "presented-reserved",
                "by-caller",
                "carried",
                "stream-escrow",
            ),
        ),
        (
            GuardInput::prepare_b_stream(call, None, None, None),
            ("none", "by-caller", "carried", "stream-escrow"),
        ),
    ];
    for (input, expected) in &cases {
        assert_eq!(layer_kinds(input), *expected, "{input:?}");
    }

    let before = ResponseGuardInput::commit_b_before_signing(3, None);
    assert_eq!(
        before.provenance,
        ResponseProvenance::checked_after_signing()
    );
    assert!(!before.require_provenance);
    let after = ResponseGuardInput::with_provenance(
        3,
        None,
        true,
        ResponseProvenance(ProvenanceState::Missing),
    );
    assert!(after.require_provenance);
    assert_eq!(
        evaluate_response_layers(&after).map_err(|d| d.layer),
        Err(GuardLayer::Outbound)
    );
}
