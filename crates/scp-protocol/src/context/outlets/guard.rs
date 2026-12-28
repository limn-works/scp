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
use crate::trust::caveat_counters::{CaveatCounters, ConsumedCounters, StagedCounters};
use crate::trust::caveats::{CheckInvocationError, InvocationCaveatBinding, InvocationCaveats};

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

/// The value-caveat verdict of one presented token for one invocation.
///
/// Only [`Self::check`], which runs
/// [`InvocationCaveats::check_invocation_local`] on the token's own caveats,
/// produces one. It keeps the token's binding and the invocation's cost and
/// time, so the counter consume that follows ([`CounterVerdict::consume_on`])
/// runs on the same token, cost and time.
#[derive(Debug, Clone)]
pub struct ValueVerdict<'a> {
    binding: &'a InvocationCaveatBinding,
    cost: Amount,
    now_secs: u64,
    result: Result<(), CheckInvocationError>,
}

impl<'a> ValueVerdict<'a> {
    /// Runs the synchronous value caveats (`input_schema`,
    /// `amount_max_per_call`, `allowed_adapters`, `allowed_target_dids`) of
    /// the presented token's `binding` for this invocation, negotiated
    /// adapter and target.
    #[must_use]
    pub fn check(
        binding: &'a InvocationCaveatBinding,
        call: Invocation<'_>,
        negotiated_adapter: Option<&PaymentAdapterRef>,
        target: Option<&DID>,
    ) -> Self {
        Self {
            binding,
            cost: call.cost,
            now_secs: call.now_secs,
            result: binding.caveats.check_invocation_local(
                call.input,
                call.cost,
                negotiated_adapter,
                target,
            ),
        }
    }
}

/// The caveat-counter verdict for one invocation.
///
/// Only [`Self::consume_on`] produces one, consuming on copies of the
/// counter records of the presented token and of every capped ancestor in
/// its chain. A streaming path's caveats carry the counters as reserved at
/// the stream open, where the open consumes or refuses them
/// ([`Self::reserve_at_stream_open`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterVerdict(CounterState);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CounterState {
    Admit,
    Exhausted(crate::trust::caveat_counters::CounterExhausted),
    ReservedAtStreamOpen,
}

impl CounterVerdict {
    /// The presented caveats of a unary path: `value`, and the counter
    /// verdict of consuming the invocation on copies of the counter records
    /// of the presented token and of every ancestor its binding names, each
    /// against its own signed cap (spec 07 §7.3.8 "Caveat counters": a cap
    /// bounds its token's subtree). `records` holds each record under its
    /// token's CID; a token with no record yet starts from an empty one.
    ///
    /// The consume takes `max_calls` one call, `amount_max_cumulative` the
    /// cost and `rate_window` one entry, for the token, cost and time `value`
    /// was checked for. `records` is read, never written: the staged copies
    /// come back for the runtime to write back once every layer admits, and a
    /// refusal at any level stages nothing at any level. A chain with no
    /// counter-bearing cap admits and stages nothing.
    #[must_use]
    pub fn consume_on<'a, S: std::hash::BuildHasher>(
        value: ValueVerdict<'a>,
        records: &std::collections::HashMap<String, CaveatCounters, S>,
    ) -> (PresentedCaveats<'a>, Option<StagedCounters>) {
        let ValueVerdict {
            binding,
            cost,
            now_secs,
            result,
        } = value;
        let presented = |counters| PresentedCaveats {
            caveats: &binding.caveats,
            value: result,
            counters,
        };
        if !binding.caveats.has_counter_bearing_caveat() && binding.ancestors.is_empty() {
            return (presented(Self(CounterState::Admit)), None);
        }
        // The presenting token first, then each ancestor; the token's staged
        // record names the ancestors so a release reaches the same set
        // (`release_chain`).
        let holders = std::iter::once((binding.ucan_cid.as_str(), &binding.caveats)).chain(
            binding
                .ancestors
                .iter()
                .map(|cap| (cap.ucan_cid.as_str(), &cap.caveats)),
        );
        let mut staged: Vec<(String, CaveatCounters)> = Vec::new();
        let mut charged: Vec<(String, InvocationCaveats)> = Vec::new();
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
                return (presented(Self(CounterState::Exhausted(exhausted))), None);
            }
            if cid == binding.ucan_cid {
                record.chain_ancestors = binding
                    .ancestors
                    .iter()
                    .map(|cap| cap.ucan_cid.clone())
                    .collect();
            }
            staged.push((cid.to_owned(), record));
            charged.push((cid.to_owned(), caps.clone()));
        }
        (
            presented(Self(CounterState::Admit)),
            Some(StagedCounters::new(
                staged,
                ConsumedCounters::new(charged, cost, now_secs),
            )),
        )
    }

    /// The streaming open's counter reservation: the consume
    /// [`Self::consume_on`] runs, on copies of the records of `binding`'s
    /// token and capped ancestors, charging `cost` at `now_secs`.
    ///
    /// The stream's value caveats ran when its input was checked
    /// ([`StreamCaveats::reserved_at_open`]), so this returns only the
    /// staged copies to write back, empty for a chain with no
    /// counter-bearing cap.
    ///
    /// # Errors
    ///
    /// The counter that refused; nothing is staged at any level.
    pub fn reserve_at_stream_open<S: std::hash::BuildHasher>(
        records: &std::collections::HashMap<String, CaveatCounters, S>,
        binding: &InvocationCaveatBinding,
        cost: Amount,
        now_secs: u64,
    ) -> Result<Vec<(String, CaveatCounters)>, crate::trust::caveat_counters::CounterExhausted>
    {
        let value = ValueVerdict {
            binding,
            cost,
            now_secs,
            result: Ok(()),
        };
        let (presented, staged) = Self::consume_on(value, records);
        presented.counters.exhaustion().map_or_else(
            || {
                Ok(staged
                    .map(|staged| staged.into_parts().0)
                    .unwrap_or_default())
            },
            Err,
        )
    }

    /// The streaming open reserves the counters (spec 06 §6.2.0.1, the
    /// streaming paragraph), so a streaming path's guard carries this
    /// verdict, which admits, and the open consumes or refuses.
    const fn reserved_at_stream_open() -> Self {
        Self(CounterState::ReservedAtStreamOpen)
    }

    /// The exhausted counter, if the verdict refuses.
    const fn exhausted(self) -> Option<CaveatKind> {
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
struct CaveatLayer<'a>(CaveatLayerKind<'a>);

#[derive(Debug)]
enum CaveatLayerKind<'a> {
    Presented {
        caveats: &'a InvocationCaveats,
        value: Result<(), CheckInvocationError>,
        counters: CounterVerdict,
    },
    NonePresented,
    RunAtTarget,
}

impl<'a> CaveatLayer<'a> {
    /// The presenting invocation token's validated caveats and the two
    /// verdicts the runtime computed for them.
    const fn presented(
        caveats: &'a InvocationCaveats,
        value: Result<(), CheckInvocationError>,
        counters: CounterVerdict,
    ) -> Self {
        Self(CaveatLayerKind::Presented {
            caveats,
            value,
            counters,
        })
    }

    /// The invocation presents no token.
    const fn none_presented() -> Self {
        Self(CaveatLayerKind::NonePresented)
    }

    /// The caller side of a cross-context invocation: the target resolves
    /// the token and runs its caveat layers (spec 06 §6.2.4 "Prepare").
    const fn run_at_target() -> Self {
        Self(CaveatLayerKind::RunAtTarget)
    }

    fn of_presented(presented: PresentedCaveats<'a>) -> Self {
        Self::presented(presented.caveats, presented.value, presented.counters)
    }

    fn of_stream(stream: StreamCaveats<'a>) -> Self {
        Self::presented(
            stream.caveats,
            stream.value,
            CounterVerdict::reserved_at_stream_open(),
        )
    }
}

/// The `OutboundPolicy` layer of an invocation.
#[derive(Debug)]
struct OutboundLayer<'a>(OutboundLayerKind<'a>);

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
    const fn carried(policy: Option<&'a OutboundPolicy>, rate: RateVerdict) -> Self {
        Self(OutboundLayerKind::Carried { policy, rate })
    }

    /// A same-context invocation crosses no interface.
    const fn same_context() -> Self {
        Self(OutboundLayerKind::SameContext)
    }

    /// The target side of a cross-context invocation: the caller context
    /// holds the `OutboundPolicy` and enforces it at Prepare-A.
    const fn enforced_by_caller() -> Self {
        Self(OutboundLayerKind::EnforcedByCaller)
    }
}

/// The `InboundPolicy` layer of an invocation.
#[derive(Debug)]
struct InboundLayer<'a>(InboundLayerKind<'a>);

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
    const fn carried(
        policy: Option<&'a InboundPolicy>,
        caller_source_role: Option<&'a str>,
    ) -> Self {
        Self(InboundLayerKind::Carried {
            policy,
            caller_source_role,
        })
    }

    /// A same-context invocation crosses no interface.
    const fn same_context() -> Self {
        Self(InboundLayerKind::SameContext)
    }

    /// The caller side of a cross-context invocation: the target context
    /// holds the `InboundPolicy` and enforces it at Prepare-B.
    const fn enforced_by_target() -> Self {
        Self(InboundLayerKind::EnforcedByTarget)
    }
}

/// The spending and budget layers of an invocation.
#[derive(Debug)]
struct EconomyLayer<'a>(EconomyLayerKind<'a>);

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
    const fn carried(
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
    const fn charged_from_stream_escrow() -> Self {
        Self(EconomyLayerKind::ChargedFromStreamEscrow)
    }

    /// The target side of a cross-context invocation: the caller context
    /// charges the invocation at Prepare-A.
    const fn charged_by_caller() -> Self {
        Self(EconomyLayerKind::ChargedByCaller)
    }
}

/// What every guarded path knows about an invocation before its layers.
#[derive(Debug, Clone, Copy)]
pub struct Invocation<'a> {
    /// The invocation time, Unix seconds (UTC).
    pub now_secs: u64,
    /// The invoking member.
    pub invoker: &'a DID,
    /// The request input.
    pub input: &'a serde_json::Value,
    /// The invocation's cost (0 for a free invocation); for a stream, the
    /// per-chunk cost.
    pub cost: Amount,
}

/// The presented token's caveats and the two verdicts computed for them, for
/// a unary path.
///
/// Only [`CounterVerdict::consume_on`] produces one, from the token's
/// [`ValueVerdict`] and its own counter record, so the caveats and both
/// verdicts belong to one token. Its fields are private; this does not
/// build:
///
/// ```compile_fail,E0451
/// let caveats = scp_protocol::trust::caveats::InvocationCaveats::empty();
/// let _ = scp_protocol::context::outlets::guard::PresentedCaveats {
///     caveats: &caveats,
///     value: Ok(()),
///     counters: unreachable!(),
/// };
/// ```
#[derive(Debug)]
pub struct PresentedCaveats<'a> {
    caveats: &'a InvocationCaveats,
    value: Result<(), CheckInvocationError>,
    counters: CounterVerdict,
}

/// The presented token's caveats and their value verdict, for a streaming
/// path, whose open reserves the counters. Only [`Self::reserved_at_open`]
/// produces one; this does not build:
///
/// ```compile_fail,E0451
/// let caveats = scp_protocol::trust::caveats::InvocationCaveats::empty();
/// let _ = scp_protocol::context::outlets::guard::StreamCaveats {
///     caveats: &caveats,
///     value: Ok(()),
/// };
/// ```
#[derive(Debug)]
pub struct StreamCaveats<'a> {
    caveats: &'a InvocationCaveats,
    value: Result<(), CheckInvocationError>,
}

impl<'a> StreamCaveats<'a> {
    /// The caveats of the token `value` was checked for, with the counters
    /// left to the stream open.
    #[must_use]
    pub fn reserved_at_open(value: ValueVerdict<'a>) -> Self {
        Self {
            caveats: &value.binding.caveats,
            value: value.result,
        }
    }
}

/// Everything [`evaluate_all_layers`] reads.
///
/// Each guarded path builds its input with the one constructor named for it.
/// The constructor fixes the layers that path does not carry (they admit,
/// §7.3.8) and takes every layer the path carries as an argument. Its fields
/// are private, and the caveat argument is a [`PresentedCaveats`] or
/// [`StreamCaveats`] that only the token's own verdicts produce, so code
/// outside this module states no layer and forges no caveat verdict. A
/// path's `None` for the caveats means the invocation presents no token; a
/// token with no `nb` caveats presents empty caveats.
#[derive(Debug)]
pub struct GuardInput<'a> {
    now_secs: u64,
    invoker: &'a DID,
    input: &'a serde_json::Value,
    cost: Amount,
    caveats: CaveatLayer<'a>,
    outbound: OutboundLayer<'a>,
    inbound: InboundLayer<'a>,
    economy: EconomyLayer<'a>,
}

impl<'a> GuardInput<'a> {
    const fn of(
        call: Invocation<'a>,
        caveats: CaveatLayer<'a>,
        outbound: OutboundLayer<'a>,
        inbound: InboundLayer<'a>,
        economy: EconomyLayer<'a>,
    ) -> Self {
        Self {
            now_secs: call.now_secs,
            invoker: call.invoker,
            input: call.input,
            cost: call.cost,
            caveats,
            outbound,
            inbound,
            economy,
        }
    }

    /// The same-context unary reserve (`reserve_outlet_economy`): the
    /// presented token's caveat layers (`None` when the invocation presents
    /// no token) and the context's economy. It crosses no interface.
    #[must_use]
    pub fn same_context_reserve(
        call: Invocation<'a>,
        caveats: Option<PresentedCaveats<'a>>,
        spending_ucan: Option<&'a UcanToken>,
        budget: &'a MemberBudgetTracker,
    ) -> Self {
        Self::of(
            call,
            caveats.map_or_else(CaveatLayer::none_presented, CaveatLayer::of_presented),
            OutboundLayer::same_context(),
            InboundLayer::same_context(),
            EconomyLayer::carried(spending_ucan, budget),
        )
    }

    /// The same-context stream open's post-input hook: the token's caveat
    /// layers, its counters reserved at the open, and the stream escrow
    /// charging the economy. It crosses no interface.
    #[must_use]
    pub fn same_context_stream_open(call: Invocation<'a>, caveats: StreamCaveats<'a>) -> Self {
        Self::of(
            call,
            CaveatLayer::of_stream(caveats),
            OutboundLayer::same_context(),
            InboundLayer::same_context(),
            EconomyLayer::charged_from_stream_escrow(),
        )
    }

    /// The unary Prepare-A, at the caller (spec 06 §6.2.4): the caller
    /// interface's `OutboundPolicy` and window verdict, and the caller
    /// context's economy. The target resolves the token and runs its caveat
    /// layers and the `InboundPolicy`.
    #[must_use]
    pub const fn prepare_a(
        call: Invocation<'a>,
        outbound_policy: Option<&'a OutboundPolicy>,
        rate: RateVerdict,
        spending_ucan: Option<&'a UcanToken>,
        budget: &'a MemberBudgetTracker,
    ) -> Self {
        Self::of(
            call,
            CaveatLayer::run_at_target(),
            OutboundLayer::carried(outbound_policy, rate),
            InboundLayer::enforced_by_target(),
            EconomyLayer::carried(spending_ucan, budget),
        )
    }

    /// The streaming Prepare-A, at the caller: the caller interface's
    /// `OutboundPolicy` and window verdict. The target runs the caveat layers
    /// and the `InboundPolicy`, and the stream escrow the target reserves
    /// charges the economy.
    #[must_use]
    pub const fn prepare_a_stream(
        call: Invocation<'a>,
        outbound_policy: Option<&'a OutboundPolicy>,
        rate: RateVerdict,
    ) -> Self {
        Self::of(
            call,
            CaveatLayer::run_at_target(),
            OutboundLayer::carried(outbound_policy, rate),
            InboundLayer::enforced_by_target(),
            EconomyLayer::charged_from_stream_escrow(),
        )
    }

    /// The unary Prepare-B, at the target: the caveat layers of the token the
    /// target resolved (`None` when the invocation presents no token), and
    /// the target interface's `InboundPolicy` with the caller's
    /// channel-authenticated role. The caller enforced the `OutboundPolicy`
    /// and charged the invocation at Prepare-A.
    #[must_use]
    pub fn prepare_b_unary(
        call: Invocation<'a>,
        caveats: Option<PresentedCaveats<'a>>,
        inbound_policy: Option<&'a InboundPolicy>,
        caller_source_role: Option<&'a str>,
    ) -> Self {
        Self::of(
            call,
            caveats.map_or_else(CaveatLayer::none_presented, CaveatLayer::of_presented),
            OutboundLayer::enforced_by_caller(),
            InboundLayer::carried(inbound_policy, caller_source_role),
            EconomyLayer::charged_by_caller(),
        )
    }

    /// The streaming Prepare-B, at the target: as [`Self::prepare_b_unary`],
    /// with the counters reserved at the stream open and the stream escrow
    /// charging the economy.
    #[must_use]
    pub fn prepare_b_stream(
        call: Invocation<'a>,
        caveats: Option<StreamCaveats<'a>>,
        inbound_policy: Option<&'a InboundPolicy>,
        caller_source_role: Option<&'a str>,
    ) -> Self {
        Self::of(
            call,
            caveats.map_or_else(CaveatLayer::none_presented, CaveatLayer::of_stream),
            OutboundLayer::enforced_by_caller(),
            InboundLayer::carried(inbound_policy, caller_source_role),
            EconomyLayer::charged_from_stream_escrow(),
        )
    }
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
        if let Err(err) = value {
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
    const fn checked_after_signing() -> Self {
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

/// Everything [`evaluate_response_layers`] reads, built by the constructor
/// named for its path.
#[derive(Debug)]
pub struct ResponseGuardInput<'a> {
    output_jcs_len: usize,
    inbound: Option<&'a InboundPolicy>,
    require_provenance: bool,
    provenance: ResponseProvenance,
}

impl<'a> ResponseGuardInput<'a> {
    /// The unary Commit-B before the target signs the receipt: the target
    /// interface's `max_response_bytes` on the output's canonical length
    /// (spec 06 §6.2.0.1). The provenance layer runs after signing, with
    /// [`Self::with_provenance`].
    #[must_use]
    pub const fn commit_b_before_signing(
        output_jcs_len: usize,
        inbound: Option<&'a InboundPolicy>,
    ) -> Self {
        Self {
            output_jcs_len,
            inbound,
            require_provenance: false,
            provenance: ResponseProvenance::checked_after_signing(),
        }
    }

    /// A response whose provenance was checked: `output_jcs_len` is the
    /// canonical length of the response (for a stream, the total over the
    /// whole payload of every chunk forwarded so far plus the one being
    /// checked, [`forwarded_chunk_jcs_len`]), `inbound` the target
    /// interface's policy, `require_provenance` the caller's
    /// `OutboundPolicy.require_provenance`, and `provenance` the verdict of
    /// [`ResponseProvenance::of_receipt`] or
    /// [`ResponseProvenance::of_stream_chunk`].
    #[must_use]
    pub const fn with_provenance(
        output_jcs_len: usize,
        inbound: Option<&'a InboundPolicy>,
        require_provenance: bool,
        provenance: ResponseProvenance,
    ) -> Self {
        Self {
            output_jcs_len,
            inbound,
            require_provenance,
            provenance,
        }
    }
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
