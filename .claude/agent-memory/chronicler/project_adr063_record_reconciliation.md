---
name: adr063-record-reconciliation
description: ADR-063 provenance-bearing projection — Decision 3 was reversed 25 min after the GitHub records were written; what the real design is, and where the #2294 ratification block belongs
metadata:
  type: project
---

ADR-063 (Provenance-Bearing Projection) reversed its own Decision 3 in commit `63413544d`
(2026-08-11T00:10:09Z), ~25 minutes after issues #2294/#2295 and comments on #2135/#2284/#2139
were written. Those records described the **rejected** design and were corrected 2026-08-11.

**The design (do not re-litigate).** Two signatures, ADR-063 §Decision 4, neither redundant:
- `BroadcastEnvelope` **V2** binds `SHA-256(encrypted_content)` + `signing_key_id`. Native path,
  pre-decryption check. Hard cutover, no dual-accept (dual-accept is a trivial downgrade).
- **`ContentAttestation`** — author Ed25519 over `SHA-256(body)` + metadata under a *second*
  separator `"SCP-CONTENT-ATTESTATION-V1:"`, carried **inside** `BroadcastContent` and therefore
  inside the AEAD ciphertext. Served at `GET /.well-known/scp/attest/<blob_id_hex>`.
- **No broadcast key is ever published, ever.** The sealed-envelope-plus-published-key shape is
  **Alt 1, REJECTED** — six disclosure harms in §Decision 3's reversal record, the decisive one
  being that it makes the §18.11.5 `Both`-scope governance-ban epoch purge (specified as
  permanent) merely advisory.

**Ratifiable = exactly one thing.** Per §Ratification: `ContentAttestation` as a **required**
new `BroadcastContent` member + the second domain separator across five SDKs, plus confirmation
that ADR-063 states the 2026-07-14 ruling faithfully. V2 and deleting `open_broadcast_trusted`
are **forced by correctness** and are NOT put to the maintainer.

**Why:** Escalating a live exploitable forgery fix onto a human signature is over-escalation
dressed as diligence. Under-escalating hides a decision; both are failures.

**How to apply — the gate-placement rule this produced.** A ratification block must sit on the
stories that *make* the commitment, never on the ones that consume it. The original PRD put
`blockedByIssues:[2294]` on gate-pbp-3 (reference verifiers) while the separator and the required
member shipped unblocked in gate-pbp-1/2 — so the commitment would have landed in a public wire
format and a pinned §25 vector before the question was answered. A gate that cannot prevent the
thing it gates is ceremony. Fix: split the ratifiable slice out of the forced slice along the
decision boundary the ADR already draws, block the two commitment-making stories, and let
everything downstream be transitively blocked via `blockedBy` (the PRD standard forbids restating
a transitive dependency).

PRD now `PBP-001..PBP-018` (was 11 → 16 → 18). Only **PBP-002** (separator + KAT) and **PBP-004**
(required member + minting) carry `blockedByIssues:[2294]`.

Related: [[project_branch_sdk_coverage_fail_closed]], [[feedback_lockstep_enforcement]].
