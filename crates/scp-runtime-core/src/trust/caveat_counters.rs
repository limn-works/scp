//! The off-mailbox durable §7.3.8 counter-store seam.
//!
//! The counter record itself,
//! [`CaveatCounters`](scp_protocol::trust::caveat_counters::CaveatCounters),
//! and its exhaustion reasons live in `scp_protocol::trust::caveat_counters`,
//! where the invocation guard reads them.

use scp_protocol::trust::caveat_counters::CounterExhausted;

// ---------------------------------------------------------------------------
// Off-mailbox durable counter-store seam (CaveatCounterApi / CounterError)
// ---------------------------------------------------------------------------

/// Failure surface for the durable §7.3.8 counter-store seam
/// ([`CaveatCounterApi`]).
///
/// Two distinct failure surfaces share one return type: caveat exhaustion
/// ([`CounterExhausted`]) is an authorization decision that flows back to the
/// invoking SDK; storage failures ([`StoreError`](crate::store::StoreError))
/// are infrastructure errors that bubble up to the runtime's general error
/// handling. Splitting them lets callers pattern-match on the difference
/// without a stringly-typed dispatch.
#[derive(Debug, thiserror::Error)]
pub enum CounterError {
    /// The caveat counter would exceed its cap. Authorization rejection.
    #[error(transparent)]
    Exhausted(#[from] CounterExhausted),
    /// The underlying persistent storage failed. Infrastructure error.
    #[error("counter store error: {0}")]
    Store(#[from] crate::store::StoreError),
}

/// SCP-OUT-021: type-erased durable counter-store seam for the off-mailbox
/// streaming pump and the manager/FFI wiring.
///
/// The per-context actor owns [`CaveatCounters`](scp_protocol::trust::caveat_counters::CaveatCounters) and mutates it under the
/// mailbox for the unary/on-mailbox invocation path (see the module docs).
/// The §5.4.5 streaming pump, however, runs OFF the actor mailbox
/// (supervisor-side) and cannot take `&mut` to actor-owned Class-S state, so
/// its open-time counter reservation and close-time release
/// ([`crate::context::outlets::dispatch::StreamCounterReservation`]) go
/// through this type-erased trait object. Boxing the concrete store as
/// `Arc<dyn CaveatCounterApi>` removes the storage generic from the pump and
/// manager call sites while preserving the CAS-style
/// `reserve_chain` / `release` operations.
///
/// The concrete durable implementation (a `ProtocolRepository`-backed store)
/// is supplied by the manager/FFI wiring; this crate defines only the seam so
/// the off-mailbox pump compiles against the trait object. The trait is
/// `Send + Sync` because invocation enforcement runs from async tasks shared
/// across executors (napi, uniffi, etc.).
pub trait CaveatCounterApi: Send + Sync {
    /// Atomically reserves one streaming open against the counter of the
    /// invocation token (`ucan_cid`, `caveats`) and of every ancestor in
    /// `ancestors`, each against its own signed cap: one call against
    /// `max_calls`, `amount` against `amount_max_cumulative`, one entry
    /// against `rate_window` (spec 07 §7.3.8 "Caveat counters"). A refusal at
    /// any level consumes nothing at any level. Returns
    /// [`CounterError::Exhausted`] for the first counter that would breach
    /// its cap and [`CounterError::Store`] on a persistence failure.
    fn reserve_chain<'a>(
        &'a self,
        context_id: &'a str,
        ucan_cid: &'a str,
        caveats: &'a scp_protocol::trust::caveats::InvocationCaveats,
        ancestors: &'a [scp_protocol::trust::caveat_counters::ChainCounterCap],
        amount: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CounterError>> + Send + 'a>>;

    /// Returns the unspent portion of a stream's open-time reservation at
    /// close-time settlement (SCP R4 HIGH-1). Decrements the
    /// `(context_id, ucan_cid, kind)` counter and the counter of every
    /// ancestor the reservation charged by `amount`
    /// ([`scp_protocol::trust::caveat_counters::release_chain`]).
    fn release<'a>(
        &'a self,
        context_id: &'a str,
        ucan_cid: &'a str,
        kind: scp_protocol::trust::CaveatKind,
        amount: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CounterError>> + Send + 'a>>;
}
