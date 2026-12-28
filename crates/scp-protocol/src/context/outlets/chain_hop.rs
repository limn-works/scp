//! The rules one cross-context outlet hop must meet in its chain.
//!
//! Sources: `05-contexts.md` §5.4.2 (the per-kind chain-depth budget and the
//! chain amplification rule) and `06-cross-context-communication.md` §6.2.4
//! "Chain-depth enforcement".
//!
//! A chain carries one `chain_depth` counter, which every hop increments. The
//! kind of the outlet a hop invokes sets the depth below which the hop is
//! admitted: a Query hop uses the full `max_chain_depth`, an Action hop
//! `max(1, max_chain_depth / 2)`. The kind the chain originates as, read from
//! the invoking UCAN chain after its full validation, bars a Query-origin
//! chain from any Action hop. [`admit_chain_hop`] applies both rules; the
//! Action budget is derived here on every call and is never a stored field.

use super::OutletKind;

/// The chain depth below which a hop that invokes a `hop_kind` outlet is
/// admitted.
///
/// For a context whose `max_chain_depth` is `max_chain_depth`, it is the
/// full depth for a Query outlet and `max(1, max_chain_depth / 2)` for an
/// Action outlet (spec 05 §5.4.2).
#[must_use]
pub const fn hop_depth_budget(hop_kind: OutletKind, max_chain_depth: u8) -> u8 {
    match hop_kind {
        OutletKind::Query => max_chain_depth,
        OutletKind::Action => {
            let half = max_chain_depth / 2;
            if half == 0 { 1 } else { half }
        }
    }
}

/// Why a hop is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChainHopRefusal {
    /// The chain originates as a Query invocation and the hop invokes an
    /// Action outlet (spec 05 §5.4.2 "Chain amplification rule"; the
    /// `amplification-violation` slug).
    #[error("a Query-origin chain cannot invoke an Action outlet (amplification-violation)")]
    AmplificationViolation,
    /// The incoming depth has reached the budget of the hop's kind.
    #[error("chain depth {incoming} reaches the {hop_kind:?} hop budget {budget}")]
    ChainDepthExceeded {
        /// The depth the hop arrives with.
        incoming: u8,
        /// The budget of the hop's kind, [`hop_depth_budget`].
        budget: u8,
        /// The kind of the outlet the hop invokes.
        hop_kind: OutletKind,
    },
}

/// Admits one hop and returns the depth the target records for it,
/// `incoming_chain_depth + 1` (spec 06 §6.2.4).
///
/// `origin_kind` is the kind the invoking UCAN chain carries, read only after
/// the target's full validation of that chain; `hop_kind` is the registered
/// kind of the outlet the hop invokes. An Action-origin chain may invoke a
/// Query outlet; the depth budget follows the invoked outlet's kind, never
/// the origin's.
///
/// # Errors
///
/// [`ChainHopRefusal::AmplificationViolation`] for a Query origin and an
/// Action hop, checked first; [`ChainHopRefusal::ChainDepthExceeded`] when
/// `incoming_chain_depth` is at or above the hop kind's budget.
pub const fn admit_chain_hop(
    origin_kind: OutletKind,
    hop_kind: OutletKind,
    incoming_chain_depth: u8,
    max_chain_depth: u8,
) -> Result<u8, ChainHopRefusal> {
    if matches!(origin_kind, OutletKind::Query) && matches!(hop_kind, OutletKind::Action) {
        return Err(ChainHopRefusal::AmplificationViolation);
    }
    let budget = hop_depth_budget(hop_kind, max_chain_depth);
    if incoming_chain_depth >= budget {
        return Err(ChainHopRefusal::ChainDepthExceeded {
            incoming: incoming_chain_depth,
            budget,
            hop_kind,
        });
    }
    Ok(incoming_chain_depth + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: OutletKind = OutletKind::Query;
    const A: OutletKind = OutletKind::Action;

    /// The Action budget is half the configured depth, never below one; the
    /// Query budget is the configured depth.
    #[test]
    fn action_budget_is_half_the_depth_and_at_least_one() {
        assert_eq!(hop_depth_budget(Q, 8), 8);
        assert_eq!(hop_depth_budget(A, 8), 4);
        assert_eq!(hop_depth_budget(A, 9), 4);
        assert_eq!(hop_depth_budget(A, 1), 1);
        assert_eq!(hop_depth_budget(A, 255), 127);
        assert_eq!(hop_depth_budget(Q, 1), 1);
    }

    /// A Query-origin chain is refused at an Action hop at every depth, and
    /// the refusal comes before the depth check.
    #[test]
    fn query_origin_refuses_an_action_hop() {
        for depth in [0, 3, 200] {
            assert_eq!(
                admit_chain_hop(Q, A, depth, 8),
                Err(ChainHopRefusal::AmplificationViolation)
            );
        }
    }

    /// Every other origin and hop pair is admitted below the hop's budget and
    /// records incoming + 1; an Action origin may invoke a Query hop, which
    /// spends the Query budget.
    #[test]
    fn admitted_hops_record_incoming_plus_one() {
        assert_eq!(admit_chain_hop(Q, Q, 7, 8), Ok(8));
        assert_eq!(admit_chain_hop(A, A, 3, 8), Ok(4));
        assert_eq!(admit_chain_hop(A, Q, 7, 8), Ok(8));
        assert_eq!(
            admit_chain_hop(Q, Q, 8, 8),
            Err(ChainHopRefusal::ChainDepthExceeded {
                incoming: 8,
                budget: 8,
                hop_kind: Q
            })
        );
    }

    /// With the default depth 8 the fifth Action hop, arriving at depth 4,
    /// exceeds the Action budget of 4, while a Query hop at depth 4 is
    /// admitted.
    #[test]
    fn fifth_action_hop_exceeds_the_default_action_budget() {
        let max = crate::provenance::attach::DEFAULT_MAX_CHAIN_DEPTH;
        assert_eq!(
            admit_chain_hop(A, A, 4, max),
            Err(ChainHopRefusal::ChainDepthExceeded {
                incoming: 4,
                budget: 4,
                hop_kind: A
            })
        );
        assert_eq!(admit_chain_hop(A, Q, 4, max), Ok(5));
    }
}
