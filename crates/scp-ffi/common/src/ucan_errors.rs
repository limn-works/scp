//! Canonical `UcanError` → `error_code` mapping shared by all FFI bridges.
//!
//! Every bridge (`PyO3`, `napi-rs`, `UniFFI`) previously inlined
//! its own `From<UcanError>` impl, all returning the same `SCP-PERM-3001`
//! code. That duplication let the bridges silently drift (as they did
//! before the round-11 fix that consolidated the ad-hoc
//! paths onto this code).
//!
//! This module exposes one function — [`ucan_error_code`] — that every
//! bridge routes through. Any change to the UCAN error classification
//! (e.g. splitting `TokenExpired` off `PERM_3001` onto `PERM_3007`)
//! happens here exactly once and propagates to every bridge.
//!
//! `UcanError` lives in `scp-protocol`, which every bridge
//! already depends on, so this function has no additional
//! feature gate.
//!
//! Provenance: `.docs/adrs/ADR-046-bridge-parity-harness.md` round 11
//! MINOR-1 (adversarial), tracking back to the cross-bridge parity
//! harness gate on `ucan_validate_malformed` in
//! `bindings/python/tests/bridge_parity/seed_operations.py`.

use crate::error_codes as codes;
use scp_protocol::crypto::ucan::UcanError;

/// Maps a [`UcanError`] to its canonical SCP error code string.
///
/// Every validation variant maps to [`codes::PERM_3001`] ("generic UCAN
/// validation failure"); [`UcanError::Custody`], a key custody failure while
/// signing, maps through [`custody_failure_code`](scp_protocol::error_codes::custody_failure_code). The exhaustive `match` is deliberate — any
/// new variant added to [`UcanError`] in `scp-protocol` becomes a
/// compile error here until a classification decision is made and the
/// match arm is added. A blanket `_ => PERM_3001` catch-all would
/// silently route new failure modes through the generic bucket.
///
/// Downstream splits (`TokenExpired` → `PERM_3007`, `TokenRevoked` →
/// `PERM_3008`) are intentionally held back until the companion test
/// updates (`bindings/python/tests/test_trust.py`) land in the same
/// change. The arms below already call out those PERM codes so the
/// refinement PR is a ~3-line diff.
#[must_use]
// Every arm currently routes to `PERM_3001` — that is deliberate, not
// redundant. The groupings document classification buckets (structural,
// scope, expiry, nonce, capability, revocation) so a future refinement
// PR can split one bucket onto a new code without re-doing the match.
// Collapsing the arms to `_ =>` would silently bypass the enforcement
// (new variants route to `PERM_3001` with no type-system prompt).
#[allow(clippy::match_same_arms)]
pub const fn ucan_error_code(err: &UcanError) -> &'static str {
    match err {
        // Structural / signature failures.
        UcanError::MalformedToken(_)
        | UcanError::DeserializationFailed(_)
        | UcanError::UnsupportedAlgorithm(_)
        | UcanError::UnsupportedVersion(_)
        | UcanError::SignatureInvalid => codes::PERM_3001,

        // Issuer / audience / scope mismatches.
        UcanError::InvalidIssuer { .. }
        | UcanError::AudienceMismatch { .. }
        | UcanError::KeyScopeMismatch { .. }
        | UcanError::SelfDelegationWithoutKeyScope
        | UcanError::CategoryAViolation { .. } => codes::PERM_3001,

        // Expiry / validity window. Natural `PERM_3007` candidates —
        // held back pending test_trust.py update (see fn doc).
        UcanError::ExpiryTooFar(_)
        | UcanError::TokenExpired
        | UcanError::TokenNotYetValid
        | UcanError::InvalidTimeRange { .. } => codes::PERM_3001,

        // Nonce failures.
        UcanError::NonceReused(_)
        | UcanError::NonceTooOld(_)
        | UcanError::NonceFuture(_)
        | UcanError::NonceFormatInvalid(_)
        | UcanError::NonceTrackerFull(_) => codes::PERM_3001,

        // Capability / delegation failures. The two caveat variants are
        // per-edge caveat-narrowing (§7.3.8 Step 7b) and time-box (Step 11b)
        // enforcement failures surfaced by the outlet-invocation validation
        // path's `TokenNbCaveatResolver`.
        UcanError::CapabilityOutsideCeiling(_)
        | UcanError::CapabilityNotGranted(_)
        | UcanError::AttenuationViolation(_)
        | UcanError::CaveatAttenuationViolation(_)
        | UcanError::CaveatTimeBoxViolation(_)
        | UcanError::DelegationChainBroken(_)
        | UcanError::CircularDelegation(_) => codes::PERM_3001,

        // Revocation. `TokenRevoked` is a natural `PERM_3008` candidate —
        // held back per fn doc. `RevocationUnauthorized` and
        // `RevocationFailed` cover the revoke-operation-side errors.
        UcanError::TokenRevoked(_)
        | UcanError::RevocationUnauthorized(_)
        | UcanError::RevocationFailed(_) => codes::PERM_3001,

        // Capability URI parsing, and a caveat set given for a token that
        // grants no outlet capability (§7.3.8 outlet scope).
        UcanError::InvalidCapabilityUri(_) | UcanError::CaveatsOnNonOutletToken => codes::PERM_3001,

        // A caller-supplied caveat set failed a §7.3.8 mint-time check: the
        // attenuation sub-class code the variant carries (`SCP-OUTLET-6114`).
        UcanError::CaveatMintLimit(err) => err.code(),

        // A key custody call failed while signing the token: the custody
        // code, not a UCAN validation code.
        UcanError::Custody(failure) => scp_protocol::error_codes::custody_failure_code(failure),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exhaustive coverage: one instance of every `UcanError` variant is
    /// passed to `ucan_error_code` and asserted to equal `PERM_3001`.
    ///
    /// This test serves two purposes:
    ///
    /// 1. **Runtime correctness guard** — if a match arm returns a raw string
    ///    literal instead of a `codes::` constant, the static regex sync test in
    ///    `trust.test.ts` passes but this test will catch a value mismatch.
    ///
    /// 2. **Runtime coverage spot-list** — this array is NOT compiler-checked;
    ///    a missing variant silently passes. The real exhaustiveness guarantee
    ///    is the `match` in `ucan_error_code` (no `_ =>` arm), which the
    ///    compiler enforces. This test exists solely to catch raw-literal drift:
    ///    a match arm returning `"SCP-PERM-3009"` instead of `codes::PERM_3009`
    ///    looks correct to the regex sync test in `trust.test.ts` but will
    ///    produce a wrong value here.
    #[test]
    fn all_variants_route_to_perm_3001() {
        let variants: &[UcanError] = &[
            // Structural / signature failures
            UcanError::MalformedToken("bad".to_owned()),
            UcanError::DeserializationFailed("json err".to_owned()),
            UcanError::UnsupportedAlgorithm("RS256".to_owned()),
            UcanError::UnsupportedVersion("0.9.0".to_owned()),
            UcanError::SignatureInvalid,
            // Issuer / audience / scope mismatches
            UcanError::InvalidIssuer {
                expected: "did:dht:expected".to_owned(),
                actual: "did:dht:actual".to_owned(),
            },
            UcanError::AudienceMismatch {
                expected: "did:dht:expected".to_owned(),
                actual: "did:dht:actual".to_owned(),
            },
            UcanError::KeyScopeMismatch {
                expected_scope: "#agent".to_owned(),
                actual_kid: "#active".to_owned(),
            },
            UcanError::SelfDelegationWithoutKeyScope,
            UcanError::CategoryAViolation {
                action: "did_document:update".to_owned(),
                kid: "#agent".to_owned(),
            },
            // Expiry / validity window
            UcanError::ExpiryTooFar(90_000_u64),
            UcanError::TokenExpired,
            UcanError::TokenNotYetValid,
            UcanError::InvalidTimeRange { nbf: 100, exp: 50 },
            // Nonce failures
            UcanError::NonceReused("abc123".to_owned()),
            UcanError::NonceTooOld("abc123".to_owned()),
            UcanError::NonceFuture("abc123".to_owned()),
            UcanError::NonceFormatInvalid("bad-nonce".to_owned()),
            UcanError::NonceTrackerFull(1024_usize),
            // Capability / delegation failures
            UcanError::CapabilityOutsideCeiling("scp:ctx:x/msg:write".to_owned()),
            UcanError::CapabilityNotGranted("scp:ctx:x/msg:write".to_owned()),
            UcanError::AttenuationViolation("widened scope".to_owned()),
            UcanError::DelegationChainBroken("aud/iss mismatch".to_owned()),
            UcanError::CircularDelegation("A->B->A".to_owned()),
            // Revocation
            UcanError::TokenRevoked("bafkreiabc".to_owned()),
            UcanError::RevocationUnauthorized("not issuer".to_owned()),
            UcanError::RevocationFailed("store write failed".to_owned()),
            // Capability URI parsing
            UcanError::InvalidCapabilityUri("*".to_owned()),
            // Caveats on a token with no outlet stem
            UcanError::CaveatsOnNonOutletToken,
        ];

        for variant in variants {
            assert_eq!(
                ucan_error_code(variant),
                codes::PERM_3001,
                "variant {variant:?} did not return PERM_3001",
            );
        }
    }

    /// A caveat set that fails a §7.3.8 mint-time check carries the
    /// attenuation sub-class code `SCP-OUTLET-6114`, not `SCP-PERM-3001`, for
    /// every variant of the mint error.
    #[test]
    fn caveat_mint_refusals_route_to_outlet_6114() {
        use scp_protocol::context::outlets::OutletKind;
        use scp_protocol::trust::caveats::CaveatMintError;
        let refusals = [
            CaveatMintError::TooManyCaveats {
                populated: 9,
                cap: 8,
            },
            CaveatMintError::HoursOfDayHighBitsSet { bits: 0x0100_0000 },
            CaveatMintError::DaysOfWeekHighBitSet { bits: 0x80 },
            CaveatMintError::OriginKindStemMismatch {
                declared: OutletKind::Query,
                inferred: OutletKind::Action,
            },
            CaveatMintError::OriginKindMixedStemRoot,
        ];
        for refusal in refusals {
            assert_eq!(
                ucan_error_code(&UcanError::CaveatMintLimit(refusal)),
                scp_protocol::context::outlets::error_codes::CODE_AUTHORIZATION_ATTENUATION
            );
        }
    }

    /// A custody failure while signing a token carries the custody code, so a
    /// caller sees key-not-found as `SCP-CRYPTO-4006`, not `SCP-PERM-3001`.
    #[test]
    fn custody_failure_routes_to_the_custody_code() {
        let failure = |kind| {
            UcanError::Custody(scp_crypto::CustodyFailure {
                kind,
                detail: "x".to_owned(),
            })
        };
        assert_eq!(
            ucan_error_code(&failure(scp_crypto::CustodyFailureKind::KeyNotFound)),
            codes::CRYPTO_4006
        );
        assert_eq!(
            ucan_error_code(&failure(scp_crypto::CustodyFailureKind::TimedOut)),
            codes::CRYPTO_4062
        );
        assert_eq!(
            ucan_error_code(&failure(scp_crypto::CustodyFailureKind::Failed)),
            codes::CRYPTO_4060
        );
    }
}
