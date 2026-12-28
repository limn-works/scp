//! The invocation guard: one pure function that ANDs every authorization
//! layer of an outlet invocation.
//!
//! Sources: `07-trust-validation-and-capabilities.md` §7.3.8 "The invocation
//! guard" and `06-cross-context-communication.md` §6.2.0.1 "Size and
//! provenance checks".
//!
//! [`evaluate_all_layers`] evaluates the request layers in the §7.3.8 order —
//! caveat time-box, value caveats, caveat counters, `OutboundPolicy`,
//! `InboundPolicy`, `SpendingCapability`, member budget — and stops at the
//! first denial, naming the layer in the returned [`GuardDenial`].
//! [`evaluate_response_layers`] evaluates the two response layers
//! (`InboundPolicy.max_response_bytes`, then `OutboundPolicy.require_provenance`)
//! once the outlet has returned.
//!
//! Both functions are pure: they read no counter and write nothing. The
//! stateful layers arrive as verdicts the runtime computed on copies (the
//! caveat counters, the §6.2.0.2 rate windows, the value-caveat check whose
//! adapter and target only the runtime knows), and the runtime consumes
//! counters, windows, budget and escrow only after the guard admits, so a
//! denied call consumes none of them.

use scp_did::DID;

use ed25519_dalek::VerifyingKey;

use super::cross_context_saga::CrossContextOutletReceipt;
use super::interface::{InboundPolicy, OutboundPolicy, RateVerdict};
use super::stream::{ChunkPayload, OutletStreamChunk, verify_chunk_signature};
use crate::crypto::ucan::UcanToken;
use crate::crypto::ucan::spending::{SpendingError, check_spending_capability};
use crate::economy::budget::{BudgetError, MemberBudgetTracker};
use crate::economy::types::{Amount, PaymentAdapterRef};
use crate::trust::CaveatKind;
use crate::trust::caveat_counters::CaveatCounters;
use crate::trust::caveats::{CheckInvocationError, InvocationCaveats};

/// The authorization layer a [`GuardDenial`] names (§7.3.8 order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuardLayer {
    /// The caveat time-box (`valid_from`, `valid_until`, `hours_of_day`,
    /// `days_of_week`).
    CaveatTimeBox,
    /// The synchronous value caveats (`input_schema`, `amount_max_per_call`,
    /// `allowed_adapters`, `allowed_target_dids`).
    CaveatValue,
    /// The counter-bearing caveats (`max_calls`, `amount_max_cumulative`,
    /// `rate_window`).
    CaveatCounter,
    /// The caller context's `OutboundPolicy` and its §6.2.0.2 windows.
    Outbound,
    /// The target context's `InboundPolicy`.
    Inbound,
    /// The §19.5 spending capability.
    Spending,
    /// The §19.3 per-member budget.
    MemberBudget,
}

impl GuardLayer {
    /// The layer's stable name, used in diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CaveatTimeBox => "caveat-time-box",
            Self::CaveatValue => "caveat-value",
            Self::CaveatCounter => "caveat-counter",
            Self::Outbound => "outbound-policy",
            Self::Inbound => "inbound-policy",
            Self::Spending => "spending-capability",
            Self::MemberBudget => "member-budget",
        }
    }
}

impl std::fmt::Display for GuardLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the denying layer refused.
#[derive(Debug, thiserror::Error)]
pub enum GuardDetail {
    /// A time-box caveat refused the invocation time.
    #[error("time-box caveat: {0}")]
    TimeBox(String),
    /// A synchronous value caveat refused the invocation.
    #[error("value caveat: {0}")]
    Caveat(CheckInvocationError),
    /// A counter-bearing caveat has no capacity left.
    #[error("caveat counter exhausted: {}", .0.as_str())]
    CounterExhausted(CaveatKind),
    /// The invoker is not in `OutboundPolicy.allowed_callers`.
    #[error("invoker is not in the outbound policy's allowed_callers")]
    CallerNotAllowed,
    /// The per-interface §6.2.0.2 window is exhausted.
    #[error("per-interface rate limit exceeded (retry after {retry_after_secs}s)")]
    InterfaceRateLimited {
        /// Seconds until the window admits another call.
        retry_after_secs: u64,
    },
    /// The per-caller §6.2.0.2 window is exhausted.
    #[error("per-caller rate limit exceeded (retry after {retry_after_secs}s)")]
    CallerRateLimited {
        /// Seconds until the caller's window admits another call.
        retry_after_secs: u64,
    },
    /// The request's canonical encoding is longer than `max_payload_bytes`.
    #[error("request payload of {actual} canonical bytes exceeds max_payload_bytes {max}")]
    PayloadTooLarge {
        /// The canonical encoding's length.
        actual: usize,
        /// The policy's limit.
        max: u32,
    },
    /// The request has no canonical encoding, so it cannot be measured.
    #[error("request payload has no canonical encoding: {0}")]
    PayloadUnencodable(String),
    /// The caller's role is not in `InboundPolicy.allowed_source_roles`.
    #[error("caller role {} is not in the inbound policy's allowed_source_roles", .role.as_deref().unwrap_or("<none>"))]
    SourceRoleNotAllowed {
        /// The caller's channel-authenticated role, if it has one.
        role: Option<String>,
    },
    /// `InboundPolicy.require_spending_ucan` is set; the saga envelope carries
    /// no §19.5 spending capability.
    #[error("the inbound policy requires a spending UCAN and the invocation carries none")]
    SpendingProofRequired,
    /// The spending capability refused the cost.
    #[error("spending capability: {0}")]
    Spending(SpendingError),
    /// The member budget refused the cost.
    #[error("member budget: {0}")]
    Budget(BudgetError),
    /// The response's canonical encoding is longer than `max_response_bytes`.
    #[error("response of {actual} canonical bytes exceeds max_response_bytes {max}")]
    ResponseTooLarge {
        /// The canonical encoding's length.
        actual: usize,
        /// The policy's limit.
        max: u32,
    },
    /// `require_provenance` is set and the response's receipt does not verify.
    #[error("the outbound policy requires provenance and the response's receipt does not verify")]
    ProvenanceMissing,
}

/// A guard denial: the layer that refused and what it refused.
#[derive(Debug, thiserror::Error)]
#[error("{layer} denied the invocation: {detail}")]
pub struct GuardDenial {
    /// The first layer that denied.
    pub layer: GuardLayer,
    /// What it refused.
    pub detail: GuardDetail,
}

/// An exhausted §6.2.0.2 outbound window, as
/// [`OutletInterface::outbound_rate_verdict`](super::interface::OutletInterface::outbound_rate_verdict)
/// found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateExhausted {
    /// The per-interface window is exhausted.
    Interface {
        /// Seconds until the window admits another call.
        retry_after_secs: u64,
    },
    /// The per-caller window is exhausted.
    Caller {
        /// Seconds until the caller's window admits another call.
        retry_after_secs: u64,
    },
}

/// The value-caveat verdict for one invocation. Only [`Self::check`], which
/// runs [`InvocationCaveats::check_invocation_local`], produces one.
#[derive(Debug, Clone)]
pub struct ValueVerdict(Result<(), CheckInvocationError>);

impl ValueVerdict {
    /// Runs the synchronous value caveats (`input_schema`,
    /// `amount_max_per_call`, `allowed_adapters`, `allowed_target_dids`) for
    /// this input, cost, negotiated adapter and target.
    #[must_use]
    pub fn check(
        caveats: &InvocationCaveats,
        input: &serde_json::Value,
        cost: Amount,
        negotiated_adapter: Option<&PaymentAdapterRef>,
        target: Option<&DID>,
    ) -> Self {
        Self(caveats.check_invocation_local(input, cost, negotiated_adapter, target))
    }
}

/// The caveat-counter verdict for one invocation.
///
/// Only [`Self::consume_on`] (which stages on copies of the counter records
/// of every token in the chain that carries a counter cap) and
/// [`Self::reserved_at_stream_open`] produce one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterVerdict(CounterState);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CounterState {
    Admit,
    Exhausted(crate::trust::caveat_counters::CounterExhausted),
    ReservedAtStreamOpen,
}

impl CounterVerdict {
    /// Consumes `cost` on copies of the counter records of the presenting
    /// token (`ucan_cid`, `caveats`) and of every ancestor in `ancestors`,
    /// each against its own signed cap: `max_calls` one call,
    /// `amount_max_cumulative` the cost, `rate_window` one entry (spec 07
    /// §7.3.8 "Caveat counters": a cap bounds its token's subtree). `records`
    /// is read, never written: the staged copies come back for the caller to
    /// write back only when every layer admits, and a refusal at any level
    /// stages nothing at any level. A chain with no counter-bearing cap
    /// admits and stages nothing.
    #[must_use]
    pub fn consume_on<S: std::hash::BuildHasher>(
        records: &std::collections::HashMap<String, CaveatCounters, S>,
        ucan_cid: &str,
        caveats: &InvocationCaveats,
        ancestors: &[crate::trust::caveat_counters::ChainCounterCap],
        cost: Amount,
        now_secs: u64,
    ) -> (Self, Vec<(String, CaveatCounters)>) {
        if !caveats.has_counter_bearing_caveat() && ancestors.is_empty() {
            return (Self(CounterState::Admit), Vec::new());
        }
        // The presenting token first, then each ancestor; the token's staged
        // record names the ancestors so a release reaches the same set
        // (`release_chain`).
        let holders = std::iter::once((ucan_cid, caveats)).chain(
            ancestors
                .iter()
                .map(|cap| (cap.ucan_cid.as_str(), &cap.caveats)),
        );
        let mut staged: Vec<(String, CaveatCounters)> = Vec::new();
        for (cid, caps) in holders {
            if staged.iter().any(|(staged_cid, _)| staged_cid == cid) {
                continue;
            }
            let mut record = records.get(cid).cloned().unwrap_or_default();
            let consumed = (|| {
                if let Some(cap) = caps.max_calls {
                    record.try_consume(CaveatKind::MaxCalls, 1, cap, 0, now_secs)?;
                }
                if let Some(cap) = caps.amount_max_cumulative {
                    record.try_consume(
                        CaveatKind::AmountCumulative,
                        cost.value(),
                        cap.value(),
                        0,
                        now_secs,
                    )?;
                }
                if let Some(window) = caps.rate_window {
                    record.try_consume(
                        CaveatKind::RateWindow,
                        0,
                        u64::from(window.max),
                        window.window_secs,
                        now_secs,
                    )?;
                }
                Ok(())
            })();
            if let Err(exhausted) = consumed {
                return (Self(CounterState::Exhausted(exhausted)), Vec::new());
            }
            if cid == ucan_cid {
                record.chain_ancestors = ancestors.iter().map(|cap| cap.ucan_cid.clone()).collect();
            }
            staged.push((cid.to_owned(), record));
        }
        (Self(CounterState::Admit), staged)
    }

    /// The streaming open reserves the counters (spec 06 §6.2.0.1, the
    /// streaming paragraph), so a streaming Prepare-B's guard carries this
    /// verdict, which admits, and the open consumes or refuses.
    #[must_use]
    pub const fn reserved_at_stream_open() -> Self {
        Self(CounterState::ReservedAtStreamOpen)
    }

    /// The exhausted counter, if the verdict refuses.
    #[must_use]
    pub const fn exhausted(self) -> Option<CaveatKind> {
        match self.0 {
            CounterState::Exhausted(exhausted) => Some(exhausted.kind()),
            CounterState::Admit | CounterState::ReservedAtStreamOpen => None,
        }
    }

    /// The counter that refused, with the value it would have reached and
    /// its cap; `None` when the verdict admits.
    #[must_use]
    pub const fn exhaustion(self) -> Option<crate::trust::caveat_counters::CounterExhausted> {
        match self.0 {
            CounterState::Exhausted(exhausted) => Some(exhausted),
            CounterState::Admit | CounterState::ReservedAtStreamOpen => None,
        }
    }
}

/// The caveat layers of an invocation.
#[derive(Debug)]
pub struct CaveatLayer<'a>(CaveatLayerKind<'a>);

#[derive(Debug)]
enum CaveatLayerKind<'a> {
    Presented {
        caveats: &'a InvocationCaveats,
        value: ValueVerdict,
        counters: CounterVerdict,
    },
    NonePresented,
    RunAtTarget,
}

impl<'a> CaveatLayer<'a> {
    /// The presenting invocation token's validated caveats and the two
    /// verdicts the runtime computed for them.
    #[must_use]
    pub const fn presented(
        caveats: &'a InvocationCaveats,
        value: ValueVerdict,
        counters: CounterVerdict,
    ) -> Self {
        Self(CaveatLayerKind::Presented {
            caveats,
            value,
            counters,
        })
    }

    /// The invocation presents no token, or a token whose `nb` carries no
    /// caveats.
    #[must_use]
    pub const fn none_presented() -> Self {
        Self(CaveatLayerKind::NonePresented)
    }

    /// The caller side of a cross-context invocation: the target resolves
    /// the token and runs its caveat layers (spec 06 §6.2.4 "Prepare").
    #[must_use]
    pub const fn run_at_target() -> Self {
        Self(CaveatLayerKind::RunAtTarget)
    }
}

/// The `OutboundPolicy` layer of an invocation.
#[derive(Debug)]
pub struct OutboundLayer<'a>(OutboundLayerKind<'a>);

#[derive(Debug)]
enum OutboundLayerKind<'a> {
    Carried {
        policy: Option<&'a OutboundPolicy>,
        rate: RateVerdict,
    },
    SameContext,
    EnforcedByCaller,
}

impl<'a> OutboundLayer<'a> {
    /// The caller context's interface: its outbound policy (`None` when it
    /// sets none) and the verdict of its §6.2.0.2 windows for this caller.
    #[must_use]
    pub const fn carried(policy: Option<&'a OutboundPolicy>, rate: RateVerdict) -> Self {
        Self(OutboundLayerKind::Carried { policy, rate })
    }

    /// A same-context invocation crosses no interface.
    #[must_use]
    pub const fn same_context() -> Self {
        Self(OutboundLayerKind::SameContext)
    }

    /// The target side of a cross-context invocation: the caller context
    /// holds the `OutboundPolicy` and enforces it at Prepare-A.
    #[must_use]
    pub const fn enforced_by_caller() -> Self {
        Self(OutboundLayerKind::EnforcedByCaller)
    }
}

/// The `InboundPolicy` layer of an invocation.
#[derive(Debug)]
pub struct InboundLayer<'a>(InboundLayerKind<'a>);

#[derive(Debug)]
enum InboundLayerKind<'a> {
    Carried {
        policy: Option<&'a InboundPolicy>,
        caller_source_role: Option<&'a str>,
    },
    SameContext,
    EnforcedByTarget,
}

impl<'a> InboundLayer<'a> {
    /// The target context's interface: its inbound policy (`None` when it
    /// sets none) and the caller's channel-authenticated role in the caller
    /// context. The saga envelope carries no §19.5 spending capability, so
    /// a policy that sets `require_spending_ucan` refuses (spec 06 §6.2.4).
    #[must_use]
    pub const fn carried(
        policy: Option<&'a InboundPolicy>,
        caller_source_role: Option<&'a str>,
    ) -> Self {
        Self(InboundLayerKind::Carried {
            policy,
            caller_source_role,
        })
    }

    /// A same-context invocation crosses no interface.
    #[must_use]
    pub const fn same_context() -> Self {
        Self(InboundLayerKind::SameContext)
    }

    /// The caller side of a cross-context invocation: the target context
    /// holds the `InboundPolicy` and enforces it at Prepare-B.
    #[must_use]
    pub const fn enforced_by_target() -> Self {
        Self(InboundLayerKind::EnforcedByTarget)
    }
}

/// The spending and budget layers of an invocation.
#[derive(Debug)]
pub struct EconomyLayer<'a>(EconomyLayerKind<'a>);

#[derive(Debug)]
enum EconomyLayerKind<'a> {
    Carried {
        spending_ucan: Option<&'a UcanToken>,
        budget: &'a MemberBudgetTracker,
    },
    ChargedFromStreamEscrow,
    ChargedByCaller,
}

impl<'a> EconomyLayer<'a> {
    /// The invoking context's economy: the §19.5 spending UCAN the
    /// invocation presents, if any, and the per-member budget.
    #[must_use]
    pub const fn carried(
        spending_ucan: Option<&'a UcanToken>,
        budget: &'a MemberBudgetTracker,
    ) -> Self {
        Self(EconomyLayerKind::Carried {
            spending_ucan,
            budget,
        })
    }

    /// A stream's cost is charged from the stream escrow the target reserves
    /// (spec 06 §6.2.0.1, the streaming paragraph).
    #[must_use]
    pub const fn charged_from_stream_escrow() -> Self {
        Self(EconomyLayerKind::ChargedFromStreamEscrow)
    }

    /// The target side of a cross-context invocation: the caller context
    /// charges the invocation at Prepare-A.
    #[must_use]
    pub const fn charged_by_caller() -> Self {
        Self(EconomyLayerKind::ChargedByCaller)
    }
}

/// Everything [`evaluate_all_layers`] reads. Each layer is explicit: a layer
/// the invocation path does not carry is the variant that path's constructor
/// names, and it admits (§7.3.8).
#[derive(Debug)]
pub struct GuardInput<'a> {
    /// The invocation time, Unix seconds (UTC).
    pub now_secs: u64,
    /// The invoking member.
    pub invoker: &'a DID,
    /// The request input.
    pub input: &'a serde_json::Value,
    /// The invocation's cost (0 for a free invocation).
    pub cost: Amount,
    /// The caveat layers.
    pub caveats: CaveatLayer<'a>,
    /// The outbound layer.
    pub outbound: OutboundLayer<'a>,
    /// The inbound layer.
    pub inbound: InboundLayer<'a>,
    /// The spending and budget layers.
    pub economy: EconomyLayer<'a>,
}

/// Evaluates every request layer of an invocation in the §7.3.8 order and
/// returns `Ok(())` iff every layer admits.
///
/// A verdict is a value only its own evaluator produces, so a caller cannot
/// state one; this does not build:
///
/// ```compile_fail,E0603
/// let admit = scp_protocol::context::outlets::guard::CounterVerdict(());
/// ```
///
/// # Errors
///
/// The first layer that denies, as a [`GuardDenial`] naming it.
pub fn evaluate_all_layers(input: &GuardInput<'_>) -> Result<(), GuardDenial> {
    if let CaveatLayerKind::Presented {
        caveats,
        value,
        counters,
    } = &input.caveats.0
    {
        caveats
            .check_time_box(input.now_secs)
            .map_err(|reason| deny(GuardLayer::CaveatTimeBox, GuardDetail::TimeBox(reason)))?;
        if let Err(err) = &value.0 {
            return Err(deny(
                GuardLayer::CaveatValue,
                GuardDetail::Caveat(err.clone()),
            ));
        }
        if let Some(kind) = counters.exhausted() {
            return Err(deny(
                GuardLayer::CaveatCounter,
                GuardDetail::CounterExhausted(kind),
            ));
        }
    }

    if let OutboundLayerKind::Carried { policy, rate } = &input.outbound.0 {
        evaluate_outbound(*policy, rate, input.invoker, input.input)?;
    }

    if let InboundLayerKind::Carried {
        policy: Some(policy),
        caller_source_role,
    } = &input.inbound.0
    {
        if !policy.allowed_source_roles.is_empty()
            && !caller_source_role
                .is_some_and(|role| policy.allowed_source_roles.iter().any(|r| r == role))
        {
            return Err(deny(
                GuardLayer::Inbound,
                GuardDetail::SourceRoleNotAllowed {
                    role: caller_source_role.map(str::to_owned),
                },
            ));
        }
        // The saga envelope carries no §19.5 spending capability, and an
        // invocation proof never stands in for one (spec 06 §6.2.4).
        if policy.require_spending_ucan {
            return Err(deny(
                GuardLayer::Inbound,
                GuardDetail::SpendingProofRequired,
            ));
        }
    }

    // A free invocation carries no spending or budget check (§19.5).
    if let EconomyLayerKind::Carried {
        spending_ucan,
        budget,
    } = &input.economy.0
        && input.cost.0 > 0
    {
        check_spending_capability(*spending_ucan, input.cost, "outlet:call")
            .map_err(|e| deny(GuardLayer::Spending, GuardDetail::Spending(e)))?;
        budget
            .can_spend(input.invoker, input.cost)
            .map_err(|e| deny(GuardLayer::MemberBudget, GuardDetail::Budget(e)))?;
    }

    Ok(())
}

/// The `OutboundPolicy` layer: `allowed_callers`, the §6.2.0.2 windows, then
/// `max_payload_bytes` on the request's canonical encoding.
fn evaluate_outbound(
    policy: Option<&OutboundPolicy>,
    rate: &RateVerdict,
    invoker: &DID,
    request: &serde_json::Value,
) -> Result<(), GuardDenial> {
    if let Some(policy) = policy
        && !policy.allowed_callers.is_empty()
        && !policy.allowed_callers.contains(invoker)
    {
        return Err(deny(GuardLayer::Outbound, GuardDetail::CallerNotAllowed));
    }
    match rate.result() {
        Ok(()) => {}
        Err(RateExhausted::Interface { retry_after_secs }) => {
            return Err(deny(
                GuardLayer::Outbound,
                GuardDetail::InterfaceRateLimited { retry_after_secs },
            ));
        }
        Err(RateExhausted::Caller { retry_after_secs }) => {
            return Err(deny(
                GuardLayer::Outbound,
                GuardDetail::CallerRateLimited { retry_after_secs },
            ));
        }
    }
    if let Some(policy) = policy {
        // Measured on the canonical bytes the saga hashes; an input with no
        // canonical encoding is refused, never measured as zero bytes.
        let canonical = crate::jcs::to_vec(request, crate::jcs::IntegerBound::Exact)
            .map_err(|e| deny(GuardLayer::Outbound, GuardDetail::PayloadUnencodable(e)))?;
        let max = usize::try_from(policy.max_payload_bytes).unwrap_or(usize::MAX);
        if canonical.len() > max {
            return Err(deny(
                GuardLayer::Outbound,
                GuardDetail::PayloadTooLarge {
                    actual: canonical.len(),
                    max: policy.max_payload_bytes,
                },
            ));
        }
    }
    Ok(())
}

/// Whether a response carries provenance (§6.2.0.1). Only the constructors
/// below produce one, each from the check that proves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseProvenance(ProvenanceState);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProvenanceState {
    Attached,
    Missing,
    CheckedAfterSigning,
}

impl ResponseProvenance {
    /// The target's receipt over the response verifies under
    /// `target_signing_key`; `None` (the key is unavailable) is no provenance.
    #[must_use]
    pub fn of_receipt(
        receipt: &CrossContextOutletReceipt,
        target_signing_key: Option<&VerifyingKey>,
    ) -> Self {
        Self::from_check(target_signing_key.is_some_and(|key| receipt.verify(key).is_ok()))
    }

    /// The unary Commit-B checks `max_response_bytes` before the target
    /// signs the receipt (spec 06 §6.2.0.1), so the provenance layer is
    /// evaluated after signing, with [`Self::of_receipt`].
    #[must_use]
    pub const fn checked_after_signing() -> Self {
        Self(ProvenanceState::CheckedAfterSigning)
    }

    const fn from_check(attached: bool) -> Self {
        Self(if attached {
            ProvenanceState::Attached
        } else {
            ProvenanceState::Missing
        })
    }

    /// A stream chunk carries provenance when it is the pinned stream's chunk
    /// (`expected_request_id`) and its operator signature verifies under
    /// `operator_pk` for `context_id`, `outlet_id` and `caveats_binding`
    /// (`05-contexts.md` §5.4.5 "Verification source at the crossing").
    #[must_use]
    pub fn of_stream_chunk(
        chunk: &OutletStreamChunk,
        operator_pk: &VerifyingKey,
        context_id: &str,
        outlet_id: &str,
        caveats_binding: &[u8; 32],
        expected_request_id: &[u8; 16],
    ) -> Self {
        Self::from_check(
            chunk.request_id == *expected_request_id
                && verify_chunk_signature(
                    chunk,
                    operator_pk,
                    context_id,
                    outlet_id,
                    caveats_binding,
                ),
        )
    }

    /// Whether provenance travels with the response.
    #[must_use]
    pub const fn is_attached(self) -> bool {
        matches!(self.0, ProvenanceState::Attached)
    }
}

/// Everything [`evaluate_response_layers`] reads.
#[derive(Debug)]
pub struct ResponseGuardInput<'a> {
    /// The length of the response's canonical (JCS) encoding. For a stream,
    /// the total over the whole payload of every chunk forwarded so far plus
    /// the one being checked ([`forwarded_chunk_jcs_len`], spec 06 §6.2.0.1).
    pub output_jcs_len: usize,
    /// The target context's inbound policy, if the interface sets one.
    pub inbound: Option<&'a InboundPolicy>,
    /// The caller context's `OutboundPolicy.require_provenance`.
    pub require_provenance: bool,
    /// Whether provenance travels with the response.
    pub provenance: ResponseProvenance,
}

/// Evaluates the response layers: `InboundPolicy.max_response_bytes`, then
/// `OutboundPolicy.require_provenance`.
///
/// # Errors
///
/// The first layer that denies, as a [`GuardDenial`] naming it.
pub fn evaluate_response_layers(input: &ResponseGuardInput<'_>) -> Result<(), GuardDenial> {
    if let Some(policy) = input.inbound {
        let max = usize::try_from(policy.max_response_bytes).unwrap_or(usize::MAX);
        if input.output_jcs_len > max {
            return Err(deny(
                GuardLayer::Inbound,
                GuardDetail::ResponseTooLarge {
                    actual: input.output_jcs_len,
                    max: policy.max_response_bytes,
                },
            ));
        }
    }
    if input.require_provenance && matches!(input.provenance.0, ProvenanceState::Missing) {
        return Err(deny(GuardLayer::Outbound, GuardDetail::ProvenanceMissing));
    }
    Ok(())
}

/// The canonical (JCS) length of the whole payload a stream chunk forwards.
///
/// `max_response_bytes` bounds the canonical bytes of the whole payload of
/// every chunk the caller receives (spec 06 §6.2.0.1): the encoded
/// `ChunkPayload`, its `@type` tag and every field included, so an end
/// chunk's provenance and an error chunk's code count with its aggregate or
/// message.
///
/// # Errors
///
/// The canonicalization failure of a payload with no canonical encoding,
/// which is refused, never measured as zero bytes.
pub fn forwarded_chunk_jcs_len(payload: &ChunkPayload) -> Result<usize, String> {
    crate::jcs::to_vec(payload, crate::jcs::IntegerBound::Exact).map(|bytes| bytes.len())
}

const fn deny(layer: GuardLayer, detail: GuardDetail) -> GuardDenial {
    GuardDenial { layer, detail }
}

#[cfg(test)]
mod tests;
