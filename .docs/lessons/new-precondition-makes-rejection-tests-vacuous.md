# A New Precondition Makes Existing Rejection Tests Vacuous

**Rule**: When you add a check that a validator applies to every input, every existing case that asserts rejection can start passing for the new reason. Re-establish each case's own reason before you call the change done.

**Date:** 2026-08-17
**Source:** pull request #2363, the ADR-025 App Attest fail-closed change — `AppleDeviceAttestation.verify(token:)`

## What happened

`verify(token:)` gained clause 5, which requires the credential ID in `authData`
to equal `SHA-256` of the credential certificate's public key and to equal the
App Attest key identifier the adapter stored. Roughly forty cases in
`AppleDeviceAttestationTests.swift` asserted `verify(token:) == false`, each
naming one clause it broke. On 2026-09-26 the maintainer ruled that the Swift
`verify` method is deleted and that the identity workstream owns the
reading-side verifier, so those cases were deleted with `verify`. That
verifier's checks now live in `scp-protocol`'s `trust::device_attestation`
module, and the harness under "How to catch it" guards their tests against the
hazard below. ADR-025, the Apple
platform adapter, no longer carries clause 5: App Attest check 6 of
`09-security-model.md` §9.3.1, reading a device attestation, now states the
credential-ID comparison and returns `Rejected{KeyIdMismatch}`.

Two hazards arrived with that clause, and both make a case pass while testing
nothing:

- Every case built its adapter through a helper that stored no key identifier.
  Clause 5 rejects every token for such an adapter, so all forty cases would have
  passed with clauses 1 through 4 deleted.
- Four cases put a certificate other than `credentialCertificate` at `x5c`
  element 0 while leaving the default credential ID in `authData`. Those tokens
  broke clause 5 as well as the clause each case names, so each would have passed
  with the anchor evaluation removed.

## The pattern

A rejection test proves nothing unless exactly one constraint fails. A new
precondition that applies to every input is the fastest way to break that, and
the suite stays green throughout, so nothing announces the loss.

## How to catch it

Run the mutation the case exists to catch. Delete the check the case names —
return `true` from it — and confirm that case fails. `verify` gained clause 5 and
the sign-counter constraint in one change, and mutating each one in turn is what
surfaced the four cases whose token broke two clauses at once. Repairing them
meant giving each token a credential ID matching its own element 0, and seeding
the adapter with that same identifier, so clause 5 holds and the named clause is
the only one left to fail.

The device-attestation reader runs that mutation in every test. Its checks are
arrays of named functions, `APP_ATTEST_CHECKS` and `PLAY_INTEGRITY_CHECKS`, and
every rejection test goes through one `rejection_case` helper, in
`crates/scp-protocol-ext/src/trust/device_attestation/app_attest/tests.rs` and
`crates/scp-protocol-ext/src/trust/device_attestation/tests/play_integrity.rs`. The
helper first reads the unmutated fixture as `Verified`, so a new precondition
that rejects the fixture fails every case at once. It then asserts the named
outcome and that the named check stopped the run, and reruns the same input
with that check removed from the array and asserts the outcome is gone, so a
case that a second check also rejects fails. The meta-test
`every_check_has_a_rejection_case` in each file fails when a check has no case.

## Related

- `.docs/lessons/two-independent-checks-bind-nothing.md` — the defect whose fix
  introduced this hazard.
