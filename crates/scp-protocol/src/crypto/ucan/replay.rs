//! How step 9 of the UCAN pipeline runs at one gate call.
//!
//! Spec 07 §7.2.1 runs step 9 (nonce format, freshness, uniqueness, and the
//! record in the context's nonce tracker) at every token-presentation boundary
//! but one: at cross-context outlet invocation, target context B re-validates a
//! stored delegation proof and checks no nonce of that proof, because the
//! §6.2.4 *Freshness / anti-replay* check on the `CrossContextOutletInvoke`
//! envelope bounds replay there (ADR-016 step 9, amendment 2026-12-27).
//!
//! [`ReplayDefense`] names those two cases. [`ReplayDefense::Tracked`] carries
//! the context's nonce tracker. [`ReplayDefense::CrossContextStoredProof`]
//! carries a [`CrossContextEnvelopeFresh`], whose fields are private and whose
//! only constructor, [`CrossContextEnvelopeFresh::check`], runs the §6.2.4
//! check, so no code reaches the exempt arm without having run it.
//!
//! The witness cannot be built from outside this module:
//!
//! ```compile_fail,E0451
//! use scp_protocol::crypto::ucan::replay::CrossContextEnvelopeFresh;
//! fn forge() -> CrossContextEnvelopeFresh {
//!     CrossContextEnvelopeFresh { nonce: [0; 16] }
//! }
//! ```

use crate::crypto::sender_keys::key_protocol_verify::{NonceDedup, REQUEST_NONCE_SIZE};

use super::validate::NonceTracker;

/// The replay defense one gate call runs at step 9 (spec 07 §7.2.1).
pub enum ReplayDefense<'a> {
    /// Step 9 runs: the gate checks the presented token's `nnc` against this
    /// tracker and records it (ADR-016 step 9). Every boundary but
    /// cross-context outlet invocation uses this arm.
    Tracked(&'a mut (dyn NonceTracker + Send)),
    /// Step 9 does not run: the token is a stored proof that target context B
    /// re-validates at cross-context outlet invocation, and the §6.2.4
    /// envelope check the witness proves bounds replay (spec 07 §7.2.1,
    /// "Cross-context outlet invocation").
    CrossContextStoredProof(CrossContextEnvelopeFresh),
}

/// Proof that one `CrossContextOutletInvoke` envelope passed the §6.2.4 check.
///
/// The §6.2.4 *Freshness / anti-replay* check found the envelope's
/// `timestamp_ms` within the clock-skew tolerance and its `nonce` absent from
/// the target context's nonce-dedup cache.
///
/// Its only constructor is [`Self::check`]. It records nothing: the caller
/// records the envelope nonce in its dedup cache when it accepts the
/// invocation.
#[derive(Debug, PartialEq, Eq)]
pub struct CrossContextEnvelopeFresh {
    /// The envelope nonce the check found absent from the dedup cache.
    nonce: [u8; REQUEST_NONCE_SIZE],
}

/// Why a `CrossContextOutletInvoke` envelope failed the §6.2.4 check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CrossContextEnvelopeError {
    /// The envelope's `timestamp_ms` differs from the target's clock by more
    /// than the clock-skew tolerance (§9.14).
    #[error("invocation timestamp outside skew tolerance (delta {delta_ms}ms > {skew_ms}ms)")]
    Stale {
        /// The absolute difference between the target's clock and the
        /// asserted timestamp, in milliseconds.
        delta_ms: u64,
        /// The tolerance, in milliseconds.
        skew_ms: u64,
    },
    /// The envelope `nonce` is in the target's nonce-dedup cache.
    #[error("invocation nonce already seen in the target's dedup cache")]
    Replayed,
}

impl CrossContextEnvelopeFresh {
    /// Runs the §6.2.4 *Freshness / anti-replay* check on one envelope.
    ///
    /// The check refuses the envelope when `|now_ms − asserted_timestamp_ms|`
    /// exceeds `skew_secs × 1000`, and then when `dedup` holds an unexpired
    /// entry for `nonce` at `now_secs`. It reads `dedup` and changes nothing.
    ///
    /// # Errors
    ///
    /// [`CrossContextEnvelopeError::Stale`] for a timestamp outside the
    /// tolerance, [`CrossContextEnvelopeError::Replayed`] for a nonce the cache
    /// holds.
    pub fn check(
        dedup: &NonceDedup,
        nonce: &[u8; REQUEST_NONCE_SIZE],
        asserted_timestamp_ms: u64,
        now_ms: u64,
        now_secs: u64,
        skew_secs: u64,
    ) -> Result<Self, CrossContextEnvelopeError> {
        let skew_ms = skew_secs.saturating_mul(1000);
        let delta_ms = now_ms.abs_diff(asserted_timestamp_ms);
        if delta_ms > skew_ms {
            return Err(CrossContextEnvelopeError::Stale { delta_ms, skew_ms });
        }
        if dedup.is_replayed_read(nonce, now_secs) {
            return Err(CrossContextEnvelopeError::Replayed);
        }
        Ok(Self { nonce: *nonce })
    }

    /// The envelope nonce the check found absent from the dedup cache.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; REQUEST_NONCE_SIZE] {
        &self.nonce
    }
}
