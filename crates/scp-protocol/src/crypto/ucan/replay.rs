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
//! only constructor is [`CrossContextNonceCache::check_envelope`]: the §6.2.4
//! check run against the dedup cache target context B owns. No code reaches
//! the exempt arm without having run that check against that cache.
//!
//! The witness cannot be built from outside this module:
//!
//! ```compile_fail,E0451
//! use scp_protocol::crypto::ucan::replay::CrossContextEnvelopeFresh;
//! fn forge() -> CrossContextEnvelopeFresh {
//!     CrossContextEnvelopeFresh { nonce: [0; 16] }
//! }
//! ```
//!
//! A caller holding a dedup cache of its own cannot build one either: no
//! function takes a [`NonceDedup`] and returns the witness.
//!
//! ```compile_fail,E0599
//! use scp_protocol::crypto::sender_keys::NonceDedup;
//! use scp_protocol::crypto::ucan::replay::CrossContextEnvelopeFresh;
//! fn forge(now_ms: u64) -> CrossContextEnvelopeFresh {
//!     CrossContextEnvelopeFresh::check(&NonceDedup::new(), &[0; 16], now_ms, now_ms, now_ms / 1000, 300)
//!         .unwrap()
//! }
//! ```
//!
//! No caller passes the check a clock: the cache checks at the clock it was
//! built with, the target context's own.
//!
//! ```compile_fail,E0061
//! use scp_protocol::crypto::ucan::replay::CrossContextNonceCache;
//! fn stepped(cache: &CrossContextNonceCache, clock: &dyn scp_clock::Clock) {
//!     let _ = cache.check_envelope(&[0; 16], 0, clock);
//! }
//! ```

use std::collections::HashMap;
use std::sync::Arc;

use scp_clock::Clock;

use crate::crypto::sender_keys::key_protocol_verify::{NonceDedup, REQUEST_NONCE_SIZE};

use super::validate::{DEFAULT_CLOCK_SKEW_TOLERANCE_SECS, NonceTracker};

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

/// The read-only step-9 check [`super::validate::evaluate_ucan`] runs (spec 07
/// §7.2.4).
///
/// It holds the context's tracker by shared reference, so an evaluation can
/// report whether the token's nonce is spendable and cannot record it.
pub enum ReplayProbe<'a> {
    /// Step 9 is probed: the token's `nnc` is checked against this tracker
    /// for format, freshness and replay.
    Tracked(&'a dyn NonceTracker),
    /// The boundary spec 07 §7.2.1 exempts from step 9: no nonce check runs,
    /// so `nonce_valid` and every later field stay `false`.
    CrossContextStoredProof,
}

/// A step-9 replay defense whose replay check can run without recording.
pub trait ReplayCheck {
    /// The step-9 replay check on `nonce`, or `None` at the boundary spec 07
    /// §7.2.1 exempts from step 9. Records nothing.
    ///
    /// # Errors
    ///
    /// Inside the `Some`: the tracker's refusal of the nonce.
    fn probe(&self, nonce: &str, token_expiry: u64) -> Option<Result<(), super::UcanError>>;
}

impl ReplayCheck for ReplayDefense<'_> {
    fn probe(&self, nonce: &str, token_expiry: u64) -> Option<Result<(), super::UcanError>> {
        match self {
            Self::Tracked(tracker) => Some(tracker.check_replay(nonce, token_expiry)),
            Self::CrossContextStoredProof(_) => None,
        }
    }
}

impl ReplayCheck for ReplayProbe<'_> {
    fn probe(&self, nonce: &str, token_expiry: u64) -> Option<Result<(), super::UcanError>> {
        match self {
            Self::Tracked(tracker) => Some(tracker.check_replay(nonce, token_expiry)),
            Self::CrossContextStoredProof => None,
        }
    }
}

/// Proof that one `CrossContextOutletInvoke` envelope passed the §6.2.4 check.
///
/// The §6.2.4 *Freshness / anti-replay* check found the envelope's
/// `timestamp_ms` within the clock-skew tolerance and its `nonce` absent from
/// the target context's nonce-dedup cache.
///
/// Its only constructor is [`CrossContextNonceCache::check_envelope`]. It
/// records nothing: the caller records the envelope nonce in the cache when it
/// accepts the invocation.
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
    /// The envelope nonce the check found absent from the dedup cache.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; REQUEST_NONCE_SIZE] {
        &self.nonce
    }
}

/// The nonce-dedup cache target context B owns for cross-context outlet
/// invocation (spec 05 §6.2.4 *Freshness / anti-replay*).
///
/// It is the one source of a [`CrossContextEnvelopeFresh`]:
/// [`Self::check_envelope`] runs the §6.2.4 check on one envelope against
/// this cache at the clock the cache was built with, the target context's
/// own, with the §9.14 clock-skew tolerance fixed, and the witness's
/// constructor is private to this module. Reads go to the inner
/// [`NonceDedup`] through `Deref`; [`Self::record`] and
/// [`Self::evict_expired`] are its two writes.
///
/// No caller passes a clock to the check. Which code may build a cache is
/// pinned by the `pipeline_wiring` assertion
/// `only_the_target_context_check_yields_the_stored_proof_witness`: Rust
/// visibility cannot confine a constructor to one module of another crate,
/// and the code that owns a context's state lives in the runtime crates.
pub struct CrossContextNonceCache {
    dedup: NonceDedup,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for CrossContextNonceCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrossContextNonceCache")
            .field("dedup", &self.dedup)
            .finish_non_exhaustive()
    }
}

impl CrossContextNonceCache {
    /// An empty cache whose entries live `ttl_secs`, checking envelopes at
    /// `clock`, the target context's clock.
    #[must_use]
    pub fn new(ttl_secs: u64, clock: Arc<dyn Clock>) -> Self {
        Self {
            dedup: NonceDedup::with_ttl(ttl_secs),
            clock,
        }
    }

    /// A cache rebuilt from persisted [`NonceDedup::entries`] and TTL,
    /// checking envelopes at `clock`, the target context's clock.
    #[must_use]
    pub fn from_entries(
        entries: HashMap<[u8; REQUEST_NONCE_SIZE], u64>,
        ttl_secs: u64,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            dedup: NonceDedup::from_entries_with_ttl(entries, ttl_secs),
            clock,
        }
    }

    /// The clock this cache checks envelopes at.
    #[must_use]
    pub const fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Runs the §6.2.4 *Freshness / anti-replay* check on one envelope.
    ///
    /// The check refuses the envelope when `|now − asserted_timestamp_ms|`
    /// exceeds the §9.14 clock-skew tolerance
    /// ([`DEFAULT_CLOCK_SKEW_TOLERANCE_SECS`]), and then when this cache holds
    /// an unexpired entry for `nonce`, both at the cache's own clock. It
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// [`CrossContextEnvelopeError::Stale`] for a timestamp outside the
    /// tolerance, [`CrossContextEnvelopeError::Replayed`] for a nonce the cache
    /// holds.
    pub fn check_envelope(
        &self,
        nonce: &[u8; REQUEST_NONCE_SIZE],
        asserted_timestamp_ms: u64,
    ) -> Result<CrossContextEnvelopeFresh, CrossContextEnvelopeError> {
        let clock = &*self.clock;
        let skew_ms = DEFAULT_CLOCK_SKEW_TOLERANCE_SECS.saturating_mul(1000);
        let delta_ms = clock.now_millis().abs_diff(asserted_timestamp_ms);
        if delta_ms > skew_ms {
            return Err(CrossContextEnvelopeError::Stale { delta_ms, skew_ms });
        }
        if self.dedup.is_replayed_read(nonce, clock.now_secs()) {
            return Err(CrossContextEnvelopeError::Replayed);
        }
        Ok(CrossContextEnvelopeFresh { nonce: *nonce })
    }

    /// Records an accepted envelope nonce at `now_secs`
    /// ([`NonceDedup::record`]).
    pub fn record(&mut self, nonce: [u8; REQUEST_NONCE_SIZE], now_secs: u64) {
        self.dedup.record(nonce, now_secs);
    }

    /// Drops the entries past their TTL at `now_secs`
    /// ([`NonceDedup::evict_expired`]).
    pub fn evict_expired(&mut self, now_secs: u64) {
        self.dedup.evict_expired(now_secs);
    }
}

impl std::ops::Deref for CrossContextNonceCache {
    type Target = NonceDedup;

    fn deref(&self) -> &NonceDedup {
        &self.dedup
    }
}
