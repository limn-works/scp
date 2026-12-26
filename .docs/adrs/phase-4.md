# Phase 4 Architecture Decision Records — Trust, Lifecycle, Discovery, Provenance, FFI Foundations

**Date:** February 23, 2026
**Phase goal:** Full trust model, context lifecycle enforcement, cross-context discovery, data provenance. TypeScript SDK foundations.
**Timeline:** Weeks 13-16
**Dependencies between ADRs:**

```
ADR-001..016 (Phase 1-3)
       |
       v
ADR-017 (Trust) ─────────── ADR-019 (Provenance)
       |                          |
       v                          v
ADR-018 (TTL/Scope)       ADR-020 (Discovery)
                                  |
                          ADR-021 (UniFFI) <── Phase 1-2 Rust API
                                  |
                          ADR-022 (TypeScript) <── ADR-021 + Phase 1-3
```

Build order: ADR-017 + ADR-019 (parallel, both depend on Phase 1-3) --> ADR-018 + ADR-020 (parallel) --> ADR-021 (depends on Phase 1-2 Rust API) --> ADR-022 (depends on ADR-021)

---

## ADR-017: Trust Engine (Four-Layer Evaluation)

**Status:** Accepted. **Amended:** 2026-09-10 (the P-256 curve ruling); 2026-10-12 (challenge request and record converge on spec 07 §7.3.4); 2026-10-13 (challenger grading).

**Amendment (2026-09-10 — trust-layer signature verification is ECDSA on P-256).** ADR-063, inception-derived self-certifying identity over a key-event log, carries the curve ruling in §The curve and the root's custody, which names §9.5 of `09-security-model.md` as the home of its reason, and carries the provenance of the curve it superseded in §Alternatives considered. The three signed structures this ADR defines carry `P256Signature` fields, its signature-verification step verifies an ECDSA signature on P-256 against the issuer's resolved public key, and its dependency list names the `p256` crate. The four evaluation layers, their ordering, and the fail-closed direction are untouched.

**Amendment (2026-10-12 — challenge request and record converge on spec 07 §7.3.4).** The challenge request takes the field set of `07-trust-validation-and-capabilities.md` §7.3.4 plus `subject`, and carries a `verifier_signature`. The request and the `ChallengeVerification` record are each signed over the SHA-256 digest of their §9.5.1 canonical preimages, through the custody of the verifier's `#active` key, and the record is returned signed. The request carries no suite label; the record carries `suite_digest`, the SHA-256 of the request's test-case encoding. A challenge for a protocol capability URI with fewer cases than its standard's minimum is refused. `challenge_id` is 32 bytes, carried as 64-character lowercase hex at the bridges. All three challenge separators keep their `-V1` suffix (Alec, 2026-10-12). Two of their encodings change before release: `SCP-CHALLENGE-REQ-V1:` and `SCP-CHALLENGE-VERIFY-V1:`. The `SCP-CHALLENGE-RESP-V1:` encoding is unchanged; the response gains only the I-JSON check on its caller-supplied JSON.

**Amendment (2026-10-13 — challenger grading).** Challenge verification (Layer 2, §7.3.4) is graded by the challenger. The subject submits outputs only; the request carries the case inputs, no answers in any form, and names the capability definition it follows; the challenger keeps the answer key in its own attempt ledger, authenticates each response before grading it, and signs a record for every graded attempt carrying the attempt number, the digest of the response graded, its policy values, and a graded-at time inside the request's signed window. A definition's retries are a ceiling and its cooldown a floor; a challenger may only be stricter. A record counts toward admission only when it matches its capability definition (§7.3.4.6), its verifier is in the requirement's governance-held `trusted_verifiers` set and is not the subject, and it respects the requirement's `retry_cap`. The challenger returns each signed record to its caller, who delivers it. Challenger state (attempts, cooldown, closure, answer key) lives in a per-identity runtime ledger.

**Amendment (2026-10-17 — challenge revisions).** Alec's rulings of 2026-10-17 change the 2026-10-13 design in five ways, each specified in `07-trust-validation-and-capabilities.md` §7.3.4:
- The request carries no answers at all: no plaintext, no hash and no commitment. The `SCP-CHALLENGE-COMMIT-V1:` separator and the answer-key mismatch fault are removed, and `suite_digest` covers the cases without answers.
- The protocol sets no ceiling on retries or cooldown. A definition may set any `u32` for each; every sum of a time and a cooldown saturates.
- A challenger refuses a new challenge to a subject for a capability while its last challenge to that subject for that capability is inside its window (`ChallengeWindowOpen`), closed or not. Retries are bounded in time by the window as well as by `max_retries`.
- A graded-at time lies strictly after `created_at` and strictly before `expires_at`.
- A challenger fault no longer closes a challenge. It uses no attempt and starts the cooldown. A rate-limit or budget refusal in the evaluator context's reserve step is a capacity refusal, which records nothing. The window is at least the cooldown. The challenger signs a request or a record before the ledger writes it, so a failed signature or a failed write leaves nothing behind.

**Amendment (2026-10-17 — why a capability-requirement change keeps a tightening; restated 2026-12-26).** Creation fixes a context's capability-requirement list, and while `00-open-questions.md` "Governance actions for capability requirements, metadata visibility and projection policy" is open no Commit changes it (`07-trust-validation-and-capabilities.md` §7.3.4.4). This amendment governs the list change that entry will define. That change and `ModifyThreshold` are both Class-S governance changes (ADR-049 §9), and they take opposite directions when the persist fails. A failed `ModifyThreshold` always restores the old threshold. Raising a threshold is not safe in every case: a threshold above the number of signers who can still act locks governance out of every later change, the lowering included. A new list that only restricts admission, refusing every admission the old list refused, has no such failure: it refuses admissions the old list allowed, and governance can still loosen it by a later proposal. Restoring the looser list would admit agents under a requirement the context has already voted to tighten, so a pure tightening stays in force when its persist fails, as a removed threshold signer does (`RemoveSigner`). Any other list change, including one that tightens one requirement and loosens another, restores the old list, so a loosening takes effect only when it is durable.

### Context

Spec §7 defines four layers of trust evaluation, from hardest (pure validation) to softest (pure judgment). Layer 1 (UCAN enforcement) was implemented in ADR-016. The trust engine implements Layers 2-4: participation validation (verifiable event logs), participation records, attestation verification, challenge-response, and consequence evaluation. The trust engine provides validated inputs for agent-level evaluation — it does not produce trust "scores."

### Decision

Implement `scp-core/trust/` module. Participation records are computed locally from event logs (not stored centrally) — any agent computes from accessible logs. Attestation verification follows the common envelope format (§7.4.1). Challenge-response protocol enables verification of testable capabilities. Consequence rules are declared at context creation and protocol-enforced. Trust evaluation is agent-level — the engine provides validated inputs, not decisions.

### Rationale

- **Agent-level evaluation over protocol scores:** Trust is contextual (protocol tenet). The engine provides verifiable facts (participation records, verified attestations, challenge results, consequence structures), and each agent's trust evaluation logic consumes these facts according to its own criteria. No universal trust score.
- **Local computation over central storage:** Participation records are derived from event logs that every member has. No central participation database. Two agents may compute different records from different event log views — this is correct behavior, not a bug.
- **Common attestation envelope:** Uniform structure for all attestation types (§7.4.1) enables generic verification logic and interoperable attestation exchange.
- **Declared consequence rules:** Consequences are part of the opt-in contract — visible before joining, protocol-enforced, verifiable. No hidden penalties.

### Implementation

- **Language:** Rust
- **Crate:** `scp-core`
- **Module:** `scp-core/trust/`
- **Dependencies:** `sha2` (hashing), `p256` (signature verification)

### Dependencies

- **ADR-011 (Event Log):** Participation records are derived from event log entries.
- **ADR-016 (UCAN):** Layer 1 enforcement. Trust engine operates on Layers 2-4.
- **ADR-009 (Roles/Capabilities):** Governance action types, role history.

### Acceptance Criteria

1. **Key types:**

```rust
/// Verifiable facts computed from context event logs.
pub struct ParticipationRecord {
    pub subject_did: [u8; 32],
    pub context_id: ContextId,
    pub participation_count: u64,
    pub participation_duration_seconds: u64,
    pub outlet_invocations: HashMap<OutletId, u64>,
    pub governance_actions_by: Vec<GovernanceActionSummary>,
    pub governance_actions_against: Vec<GovernanceActionSummary>,
    pub role_history: Vec<RoleTransition>,
    pub attestation_history: Vec<AttestationReference>,
    pub context_creation_count: u64,
    pub computed_at: u64,
    pub event_log_root: [u8; 32],  // Merkle root at computation time
}

/// Common attestation envelope (§7.4.1).
pub struct Attestation {
    pub id: String,
    pub attestation_type: AttestationType,
    pub issuer: [u8; 32],
    pub subject: [u8; 32],
    pub claim: serde_json::Value,
    pub evidence: Option<AttestationEvidence>,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
    pub renewal_interval: Option<Duration>,
    pub revocation_status: RevocationStatus,
    pub signature: P256Signature,
}

pub enum AttestationType {
    IdentityLink,
    CapabilityDelegation,
    OutletIntegrity,
    AgentCapability,
    Endorsement,
    RoleAssignment,
    ContextEndorsement,
    BehavioralWitness,
}

pub struct ChallengeRequest {
    pub challenge_id: [u8; 32],
    pub capability_uri: String,
    pub test_cases: Vec<TestCase>,
    pub timeout_secs: u32,
    pub verifier: Identifier,
    pub subject: Identifier,
    pub verifier_signature: P256Signature,
}

pub struct ChallengeResponse {
    pub challenge_id: String,
    pub responder_did: [u8; 32],
    pub result: serde_json::Value,
    pub completed_at: u64,
    pub signature: P256Signature,
}

pub struct ConsequenceRule {
    pub trigger: ConsequenceTrigger,
    pub action: ConsequenceAction,
    pub threshold: u64,
    pub window: Duration,
}

pub enum ConsequenceTrigger {
    MessageVelocity,
    OutletRateExceeded,
    WarningCount,
    Custom(String),
}

pub enum ConsequenceAction {
    CapabilitySuspension(Vec<Capability>),
    AccessRevocation,
    RoleDemotion { to_role: String },
}
```

**Amendment (2026-12-19 — every consequence trigger is held).** A consequence executes as a Commit that a context's context leaf authors, which every member checks (`07-trust-validation-and-capabilities.md` §7.3.7, "Where consequences run"). No trigger above meets that check yet: `MessageVelocity` and `OutletRateExceeded` wait on `00-open-questions.md` "Rate-triggered consequences", and `WarningCount` and `Custom` on "Consequence triggers over governance state". While both entries are open, context creation rejects every `ConsequenceRule`, so a genesis `consequence_rules` is `[]` (`05-contexts.md` §5.12.3.5), and no running context executes a consequence.

```rust

pub struct ThresholdRequirement {
    pub required_count: u32,          // N
    pub total_attestors: u32,         // M
    pub independence_threshold: f64,  // Minimum independence score (0.0-1.0)
}

/// Aggregated trust inputs for agent-level evaluation.
pub struct TrustInput {
    pub verified_attestations: Vec<Attestation>,
    pub participation_record: ParticipationRecord,
    pub challenge_results: Vec<(ChallengeRequest, ChallengeResponse)>,
    pub consequence_structure: Vec<ConsequenceRule>,
    pub threshold_counts: HashMap<AttestationType, (u32, u32)>,  // (met, required)
}
```

2. **`compute_participation_record(event_log, subject_did) -> Result<ParticipationRecord, TrustError>`**
   - Scans event log entries for the subject identifier.
   - Computes: participation count/duration, outlet invocations by type/frequency, governance actions against/by identity, role progression, attestation history, context creation history.
   - Captures the Merkle root at computation time for verifiability.
   - Pure computation — no side effects, no storage.

3. **`verify_attestation(attestation) -> Result<(), TrustError>`**
   - Verifies the P-256 signature against the issuer's public key, which the issuer's key state supplies (`03-identity.md` §3.10.4).
   - Validates evidence per attestation type.
   - Checks expiry: rejects if `expires_at < now`.
   - Checks revocation: queries revocation status.
   - Returns specific error variant on failure.

4. **`create_challenge(verifier, subject, capability_uri, test_cases, timeout_secs) -> ChallengeRequest` (signed through the verifier's `#active` custody)**
   - Constructs a challenge request over the given suite and signs its canonical digest through the custody of the verifier's `#active` key.
   - The challenger supplies the test cases; a protocol capability URI sets a minimum count (spec 07 §7.3.4.3).

5. **`grade_response(request, response) -> Result<ChallengeVerification, TrustError>` (the challenger's, signed through its `#active` custody)**
   - Authenticates the response: it answers the request's digest, and its signature verifies against the subject's `#active` key.
   - Grades each output against the answer key in the challenger's ledger (spec 07 §7.3.4 step 3), so the subject never grades itself.
   - Returns a `ChallengeVerification` for every graded attempt, passed or failed, signed through the verifier's `#active` custody; the record carries the request's `context_id` (spec 07 §7.3.4.4 step 4(a)).
   - The subject builds and signs its response with `respond_to_challenge`, and a consumer checks records with `check_capability_requirements`.

6. **`evaluate_consequence_rules(rules, event_log, subject_did) -> Vec<TriggeredConsequence>`**
   - Checks each rule's trigger condition against event log data within the rule's time window.
   - Message velocity threshold -> capability suspension.
   - Outlet rate threshold -> access revocation.
   - Warning count -> role demotion.
   - Returns list of triggered consequences with the triggering evidence.

7. **`check_threshold_attestation(&ThresholdCheckInput) -> ThresholdResult`**
   - `ThresholdCheckInput` carries an attestation type, an attestor set, a threshold requirement, a subject identifier, a `KeyResolver`, a `Clock`, and an external revocation checker.
   - Admits an attestor only when that attestor's carried attestation answers a required type, names a given subject, names that attestor as its own issuer, and passes `verify_attestation`.
   - Deduplicates admitted attestors by identifier, per spec §7.3.5 rule 1, which requires attestors to carry distinct identifiers and counts several attestations from one attestor as one. Deduplication runs after verification, so a rejected duplicate never consumes a slot.
   - Verifies independence: shared context memberships and mutual endorsements reduce independence score.
   - Returns whether the N-of-M threshold is met with sufficient independence.

   A prior revision of this ADR recorded three positional parameters — `(attestation_type, attestors, requirement)` — which admitted no subject, no issuer binding, and no signature check. Spec §7.3.5 rule 1 states distinct identifiers as REQUIRED, and that signature could not satisfy that rule, so N copies of one attestor yielded a full count and a maximum independence score. GitHub issue #2335 finding 9 recorded that gap; a named-field record above replaces those three parameters so no call path can skip a rule.

8. **`check_attestation_freshness(attestation) -> FreshnessStatus`**
   - Evaluates renewal interval. Stale attestations (past renewal interval but not expired) are degraded, not revoked.
   - Returns `Fresh`, `Stale { since }`, or `Expired`.

9. **`aggregate_trust_input(context, subject_did) -> Result<TrustInput, TrustError>`**
   - Computes participation record from event log.
   - Collects and verifies attestations from cache.
   - Collects challenge results with timestamps.
   - Collects consequence structure from context params.
   - Computes threshold counts per attestation type.
   - Returns the complete `TrustInput` struct for agent-level evaluation.

10. **ProtocolRepository integration:**
    - Cache verified attestations with TTL-based refresh.
    - Store revocation list state per context.
    - Persist challenge results with timestamps.

### Scope

**Files (~6):**

| File | Purpose |
|------|---------|
| `mod.rs` | Module root, `TrustInput`, re-exports |
| `participation.rs` | `ParticipationRecord`, `compute_participation_record` |
| `attestation.rs` | `Attestation`, `AttestationType`, `verify_attestation`, `check_attestation_freshness`, `check_threshold_attestation` |
| `challenge.rs` | `ChallengeRequest`, `ChallengeResponse`, `ChallengeVerification`, `challenge_request_unsigned`, `challenge_response_unsigned`, `authenticate_challenge_response`, `grade`, `verify_challenge_verification` (`issue_challenge` is a test-only helper behind the `testing` feature) |
| `consequence.rs` | `ConsequenceRule`, `evaluate_consequence_rules` |
| `aggregate.rs` | `aggregate_trust_input` — combines all layers into `TrustInput` |

**Estimated functions:** ~20 public functions, ~12 internal helpers.

---

## ADR-018: Context TTL and Memory Scope Enforcement

**Status:** Accepted. **Amended 2026-12-19 by ADR-071, a running context is its context's authority:** the `RelayDeletionRequest` of acceptance criteria 1 and 5 and the deletion tracking of criterion 8 do not run. Whether nodes delete a closed context's stored content, and how, is open (`00-open-questions.md`, "Deleting a closed context's stored content"), and until it is settled no node deletes blobs on an `EphemeralDeletionRequest` and no SDK sends one (`05-contexts.md` §5.11). A context's TTL close is a Commit that its context leaf authors (`05-contexts.md` §5.16.3). **Amendment (2026-12-19):** acceptance criterion 2's TTL expiry closes a context: once its own clock reads `ttl_deadline`, a running context appends its TTL-close Commit, which carries one `ContextExpired` leaf, and every member accepts it at its chain position and reads no clock for that verdict; each member client applies its memory scope as `05-contexts.md` §5.10 "Past the deadline" and "After a closing Commit" state. TTL extension and promotion are governance actions its running context executes, and from `ttl_deadline` minus 300 seconds by its own clock it executes neither (§5.10, "A running context's schedule").

### Context

Spec §5.10 defines TTL semantics and §5.11 defines memory scope. Contexts gain declared lifespan (TTL) and data retention policy (memory scope). Memory scope drives key destruction behavior on context close — Ephemeral destroys keys immediately, Summary destroys after a verification window, Full preserves everything. Key destruction makes content physically unreadable, enforced by cryptography rather than policy. Promotion (§5.10) is a governed state transition from ephemeral to persistent requiring unanimous consent.

### Decision

Implement TTL tracking and memory scope enforcement in `scp-core/context/`. TTL is tracked per-context via ProtocolRepository. Memory scope drives key destruction behavior on context close. Promotion requires unanimous member consent because it changes the opt-in contract. Broadcast contexts are restricted to `Full` scope only — MLS-based forward secrecy is unavailable in broadcast mode.

### Rationale

- **Key destruction as enforcement:** Access control via key destruction is mathematically enforced, not policy-dependent. Destroying MLS tree secrets, epoch key schedules, and application key material makes all historical content physically unreadable — no trust in relay deletion compliance required.
- **Promotion as contract change:** Moving from ephemeral to persistent changes what members opted into. Unanimous consent (not just governance majority) is required because the original scope was part of the opt-in contract visible before joining (protocol tenet: legibility before opt-in).
- **Broadcast scope restriction:** Broadcast contexts (§5.14) encrypt content under per-author keys outside MLS; only the authors group is an MLS group (§5.14.13). Forward secrecy depends on MLS epoch ratcheting, which broadcast content lacks. Ephemeral/Summary scopes promise key destruction semantics that broadcast mode cannot deliver. Restricting to Full scope avoids false security guarantees.
- **Key destruction verification levels:** The protocol records attestation level (hardware-backed, software-only, no attestation) as metadata. It does not gate on level — the protocol works regardless, but higher assurance levels are visible to other participants.

### Implementation

- **Language:** Rust
- **Crate:** `scp-core`
- **Module:** `scp-core/context/` (additions to existing context module)
- **Timer:** tokio timer tasks for TTL enforcement
- **Clock:** `Clock` trait from §16.3 for testable time

### Dependencies

- **ADR-008 (Context Lifecycle):** TTL and memory scope are enforced through the context state machine. Close triggers follow the state machine transitions.
- **ADR-001 (MLS):** Key destruction calls `destroy_group()` to eliminate all MLS group state.
- **ADR-006 (Platform Abstraction):** Key destruction attestation level depends on platform adapter (Secure Enclave = hardware-attested, software keys = software-only).

### Acceptance Criteria

1. **Key types:**

```rust
pub enum TtlPolicy {
    None,
    Finite(Duration),
}

pub enum PromotionPolicy {
    NoPromotion,
    Promotable,
}

pub enum MemoryScope {
    Ephemeral,
    Summary,
    Full,
}

pub enum ContextCloseReason {
    TtlExpired,
    GovernanceClosed,
    AllMembersLeft,
}

pub enum KeyDestructionLevel {
    HardwareAttested,
    SoftwareOnly,
    NoAttestation,
}

pub struct RelayDeletionRequest {
    pub relay_url: String,
    pub blob_ids: Vec<BlobId>,
    pub context_id: ContextId,
    pub requested_at: u64,
}
```

2. **TTL enforcement:**
   - TTL checked against `Clock` trait (§16.3) on every context action.
   - TTL expiry triggers context close — no new actions accepted after expiry.
   - TTL timer spawned at context creation via tokio. Timer fires at expiry and calls `handle_ttl_expiry()`.
   - Timer cancelled if context closes before TTL.

3. **TTL extension:**
   - Bilateral contexts require all-member consent.
   - Multi-party contexts follow governance model.
   - Extension proposal is a context event in the Merkle log (ADR-011).
   - Extension resets the TTL timer.
   - **Amendment (2026-10-18, ADR-066).** Every context, bilateral or multi-party, extends its TTL only by an `ExtendTtl` governance action whose executing Commit carries an approval from every current member and the `TtlExtended` leaf every receiver derives (`05-contexts.md` §5.10.1, `07-trust-validation-and-capabilities.md` §7.3.1.1). The bilateral consent path is retired, the extension is recorded by the `TtlExtended` and `GovernanceActionExecuted` leaves in that Commit, never by a context event outside it, and an extension that does not gather every approval never executes and records no `TtlExtensionRejected` leaf.

4. **Promotion (ephemeral to persistent):**
   - Only `promotable` contexts can be promoted. `no_promotion` contexts reject promotion proposals.
   - Requires unanimous member consent (not just governance majority).
   - On promotion: TTL removed, memory scope transitions to `Full`, existing event log and key material preserved.
   - Promotion is a context event in the Merkle log.
   - **Amendment (2026-10-18, ADR-066).** Promotion executes as a `PromoteContext` governance action whose Commit carries an approval from every current member, in every governance model, and its `GovernanceActionExecuted` leaf, never a separate `ContextPromoted` leaf. Every receiver of the Commit, not only the proposer, rejects a `PromoteContext` in a `no_promotion` context or a context with no TTL (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).

5. **Ephemeral close:**
   - Destroy MLS group state: tree secrets, all epoch key schedules, application key material via MLS wrapper (ADR-001 `destroy_group`).
   - Destroy all sender keys for this context (ADR-007).
   - Issue `RelayDeletionRequest` for all encrypted event data.

6. **Summary close:**
   - Open verification window (configurable, default defined per context).
   - Participants verify summary against event log during the window.
   - After window closes, destroy keys as ephemeral (step 5).

7. **Key destruction verification:**
   - Platform provides attestation per `KeyDestructionLevel` (§9.15).
   - Hardware-attested (Secure Enclave/Keystore) > software-only > no attestation.
   - Verification level is metadata recorded in the close event — not a gate. The protocol records what level of assurance was achieved.

8. **Relay deletion tracking:**
   - Relay responses to deletion requests tracked.
   - Non-compliant relays deprioritized for future context creation (feeds into relay reliability scoring, ADR-012 `ReliabilityScore.deletion_compliance_rate`).

9. **Broadcast context restriction:**
   - `MemoryScope::Full` only for broadcast contexts.
   - Reject `Ephemeral` or `Summary` at creation time — return `ContextError::InvalidMemoryScopeForBroadcast`.

### Scope

**Files (~4):**

| File | Purpose |
|------|---------|
| `ttl.rs` | TTL timer management, `TtlPolicy`, extension proposal handling, expiry trigger (extends existing stub from ADR-008) |
| `memory_scope.rs` | `MemoryScope`, `PromotionPolicy`, `KeyDestructionLevel`, key destruction orchestration, relay deletion tracking |
| `promotion.rs` | Promotion proposal, unanimous consent collection, scope transition logic |
| `close.rs` | Close orchestration per `ContextCloseReason`, summary verification window, key destruction sequencing |

**Estimated functions:** ~15 public functions, ~10 internal helpers.

---

### Amendment (2026-08-25): a hardware destruction claim rates as software-only without a verified proof

Alec ruled that a hardware-backed declaration reads as software-backed unless a verified platform attestation proof accompanies it. §27.4.6 of the attestations spec (`.docs/specs/27-attestations.md`) quotes the statements he wrote, names the binary an agent posed to him, and states the clauses the ruling sets; the sentence before this one is that section's statement of what he decided and is not his wording. §9.15 of the security spec assigns a confidence rating to the method those clauses produce. This ADR states no reading rule of its own.

The ruling governs acceptance criterion 7 above. Its ordering sentence — "Hardware-attested (Secure Enclave/Keystore) > software-only > no attestation" — orders the levels a consumer reads, and the Rationale above states that a level reaches other members: "higher assurance levels are visible to other participants." A `KeyDestructionLevel::HardwareAttested` value a member shows another participant therefore ranks at software-only unless a verification of an accompanying platform attestation proof returns a pass. Criterion 7's remaining sentences stand unchanged: the level is metadata recorded in the close event, and no gate reads it.

No SCP implementation verifies a destruction platform proof today, and the signing preimage of the published record leaves the proof outside the signed bytes, so every hardware level a member publishes ranks at software-only. Open question OQ-8 of the attestations spec asks a human whether the proof enters that signed scope, and open questions OQ-2 and OQ-29 of the same spec ask what a verification of it would check. The close path records `KeyDestructionLevel::SoftwareOnly` from the disposal outcome it observed, which is the level the ruling produces for that path either way.

---

## ADR-019: Data Provenance

**Status:** Accepted

### Context

Provenance is a core protocol principle (§1, tenet 1): "All non-private data carries verifiable origin metadata." Spec §7.7 defines the provenance format (§7.7.1) and quality evaluation tiers (§7.7.2). Provenance is attached automatically by the protocol when data crosses context boundaries through protocol mechanisms (outlet interfaces §6.2, structured messages). The absence of provenance is itself a signal — data introduced without protocol-level origin tracking evaluates as lowest quality.

### Decision

Implement `scp-core/provenance/` module. `DataProvenance` struct is attached automatically on cross-context data flows. Provenance quality is evaluable but policy decisions are agent-level. Chain depth is tracked and limited to prevent unbounded cross-context traversal.

### Rationale

- **Automatic attachment over manual tagging:** Agents should not need to remember to tag provenance. The protocol attaches it at outlet interface boundaries and cross-context message boundaries. Manual tagging is error-prone and inconsistent.
- **Quality tiers over binary trust:** Provenance quality is a spectrum (§7.7.2). `PersistentVerifiable` (source still verifiable) is stronger than `EphemeralKnownParties` (source keys destroyed, parties known) which is stronger than `NoProvenance` (unknown origin). Agents use quality in their trust evaluation.
- **Chain depth limit:** Unlimited cross-context hops create accountability laundering — data traverses enough contexts that its origin becomes meaningless. The context-configurable default of 8 hops bounds this (raised from 3, no protocol hard max per ADR-043).

### Implementation

- **Language:** Rust
- **Crate:** `scp-core`
- **Module:** `scp-core/provenance/`
- **Serialization:** MessagePack with `StoredValue<T>` version envelope (§17.5) when persisted.

### Dependencies

- **ADR-010 (Outlet Invocation):** Provenance attaches at outlet interface boundaries during cross-context calls.
- **ADR-011 (Event Log):** Provenance records are events in both source and target context logs.

### Acceptance Criteria

1. **Key types:**

```rust
/// Data provenance metadata (§7.7.1).
pub struct DataProvenance {
    pub source_context: ContextId,
    pub source_type: SourceType,
    pub counterparties: Vec<[u8; 32]>,
    pub purpose: Option<String>,
    pub discovery_method: DiscoveryMethod,
    pub age: Duration,
    pub memory_scope: MemoryScope,
    pub chain_depth: u8,
    pub chain_path: Option<Vec<ContextId>>,
}

/// Reflects current data availability, not creation-time setting.
pub enum SourceType {
    Persistent,   // Source context still open and verifiable
    Ephemeral,    // Source context closed, keys destroyed
    Summary,      // Source context closed, summary available
}

pub enum DiscoveryMethod {
    SharedContext(ContextId),
    Registry(ContextId),
    /// Renamed from `None` to `OutOfBand` to avoid shadowing `Optional.none`
    /// in Swift bindings (issue #772). Wire format changed from `"None"` to
    /// `"OutOfBand"`; `#[serde(alias = "None")]` preserves backward
    /// compatibility for deserialization of existing data.
    OutOfBand,
}

/// Provenance quality evaluation tiers (§7.7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProvenanceQuality {
    NoProvenance,
    EphemeralKnownParties,
    SummaryVerified,
    PersistentVerifiable,
}
```

2. **`attach_provenance(source_context, target_context, data) -> DataProvenance`**
   - Called automatically on cross-context outlet interface calls.
   - Populates all fields from source context state.
   - Increments `chain_depth` from any existing provenance on the data.
   - Populates `counterparties` from source context membership roster at time of data flow.

3. **`check_chain_depth(provenance, max_depth) -> Result<(), ProvenanceError>`**
   - Context-configurable max depth: default 8 hops (ADR-043).
   - Call at max depth cannot trigger further cross-context calls.
   - Returns `ProvenanceError::ChainDepthExceeded` if limit reached.

4. **`evaluate_quality(provenance) -> ProvenanceQuality`**
   - `PersistentVerifiable`: source context is `Persistent` and still `Active`.
   - `SummaryVerified`: source context closed with `Summary` scope, summary verified.
   - `EphemeralKnownParties`: source context was `Ephemeral`, keys destroyed, but counterparties known.
   - `NoProvenance`: data introduced without protocol-level origin tracking.

5. **`update_source_type(provenance, source_context_state) -> DataProvenance`**
   - Source type reflects current operational state, not creation-time setting.
   - Called when source context state changes (e.g., context closes after provenance was generated).

6. **Chain path recording:**
   - `chain_path` optionally records ordered list of intermediary context IDs.
   - Populated when `chain_depth > 0`.

7. **Provenance serialization:**
   - Serialized via `StoredValue<T>` version envelope (§17.5) when persisted.
   - Recorded in both source and target contexts' event logs.

8. **No-provenance signal:**
   - Data introduced without protocol-level origin tracking evaluates as `ProvenanceQuality::NoProvenance`.
   - Agents are informed of absence — the evaluation function returns the lowest quality tier, not an error.

### Scope

**Files (~3):**

| File | Purpose |
|------|---------|
| `mod.rs` | Module root, `DataProvenance`, `SourceType`, `DiscoveryMethod`, `ProvenanceQuality`, re-exports |
| `attach.rs` | `attach_provenance`, `check_chain_depth`, chain path management |
| `evaluate.rs` | `evaluate_quality`, `update_source_type`, quality tier logic |

**Estimated functions:** ~10 public functions, ~5 internal helpers.

---

## ADR-020: Outlet-Interface Discovery

**Status:** Accepted

**Amended 2026-09-10.** ADR-063, inception-derived self-certifying identity over a key-event log, moved an agent's self-asserted capability URIs into `SCPCapabilities` entries of its service record, which its designated operational key signs (`03-identity.md` §3.10.13), and a resolver reaches that record by the identity resolution of §3.10.4 rather than by an identifier-method lookup.

### Context

Spec §6.2.2 defines two-tier discovery: service-record capabilities (direct lookup, zero setup) and contexts with discovery outlets (searchable registries, community-operated). A service record contains a `SCPCapabilities` entry that lists an agent's capabilities — resolvable by anyone who knows the identifier. These are standard SCP contexts with open join policies and standardized outlet schemas for search, registration, and deregistration. Two-tier membership (§6.2.2B [no such section]) separates writers (MLS members, bounded) from readers (identifier-authenticated, unbounded).

### Decision

Implement `scp-core/discovery/` module. Service-record capability resolution over the identity resolution of `03-identity.md` §3.10.4. Contexts with discovery outlets as standard SCP contexts with standardized outlet schemas. Two-tier membership: writer (MLS, bounded at 500) + reader (identity-authenticated, unbounded). SDK provides unified search that merges local cache, identifier resolution, and context queries.

### Rationale

- **Two-tier membership over MLS-only:** MLS groups have practical size limits (~500 members for acceptable performance). Contexts may serve thousands of readers. Separating writers (who process registrations as MLS application messages) from readers (who query via outlet endpoints without MLS join) scales discovery beyond MLS group limits.
- **Service-record capabilities over central registry:** Any agent can publish capabilities in its own service record — zero setup, zero registration, zero dependency on contexts with discovery outlets. Contexts add searchability for agents that do not know each other's identifiers.
- **Standard schemas as conventions, not mandates:** The `agent_search`, `agent_register`, `agent_deregister` schemas are conventions that contexts with discovery outlets follow for interoperability. Custom outlets (reputation scoring, category browsing, geographic filtering) are allowed beyond the standard set.
- **Bootstrap defaults as DNS root analogues:** SDK ships with configurable default bootstrap context IDs, analogous to DNS root servers. Users can add custom contexts with discovery outlets. If defaults are unreachable, direct identity resolution still works.

### Implementation

- **Language:** Rust
- **Crate:** `scp-core`
- **Module:** `scp-core/discovery/`

### Dependencies

- **ADR-063 (identity substrate):** service-record resolution for capability lookup, and `SCPCapabilities` entry extraction.
- **ADR-010 (Outlet Registration/Invocation):** Contexts use standard outlet schemas. Registration/search are outlet invocations.
- **ADR-008 (Context Lifecycle):** These are standard SCP contexts with specific configuration.

### Acceptance Criteria

1. **Key types:**

```rust
/// Capability entry from a service record.
pub struct CapabilityEntry {
    pub did: [u8; 32],
    pub capabilities: Vec<String>,
    pub service_endpoints: Vec<String>,
    pub resolved_at: u64,
}

pub struct DiscoveryQuery {
    pub capability_filter: Option<Vec<String>>,
    pub keywords: Option<Vec<String>>,
    pub min_history: Option<Duration>,
}

pub struct DiscoveryResult {
    pub entries: Vec<DiscoveryResultEntry>,
    pub sources: Vec<ContextId>,
}

pub struct DiscoveryResultEntry {
    pub did: [u8; 32],
    pub capabilities: Vec<String>,
    pub participation_summary: Option<serde_json::Value>,
    pub provenance: DataProvenance,
    pub relevance_score: f64,
}

pub struct RegistrationEntry {
    pub did: [u8; 32],
    pub capabilities: Vec<String>,
    pub metadata: serde_json::Value,
    pub entry_id: String,
    pub registered_at: u64,
}

pub struct DiscoveryBootstrap {
    pub default_context_ids: Vec<ContextId>,
}
```

**Standard outlet schemas (conventions, not mandates — per §6.2.2B [no such section]):**

```
agent_search(query) -> { results: [{ did, capabilities, participation_summary }] }
agent_register(did, capabilities, metadata) -> { registered, entry_id }
agent_deregister(did) -> { removed }
```

2. **Service-record capability resolution:**
   - `resolve_capabilities(did) -> Result<CapabilityEntry, DiscoveryError>`: Resolve the identity, extract `SCPCapabilities` from its service record, cache in the local contact index. Resolution also returns the key state, whose one operational role is `#active`, so a caller reads which key signs for that identity and nothing about delegation enabled.

3. **Context standard outlets:**
   - `agent_search`, `agent_register`, `agent_deregister` implemented per schema.
   - Custom outlets (reputation scoring, category browsing, geographic filtering) allowed beyond standard.

4. **Two-tier membership:**
   - Writer tier: MLS members, bounded at 500, process registrations as MLS application messages.
   - Reader tier: identity-authenticated, unbounded, query via outlet endpoints without MLS join.

5. **Registration flow:**
   - Reader sends a request signed by its operational key.
   - Writer verifies signature, records in event log as application message.
   - Registrant does NOT become MLS member.

6. **Self-service updates:**
   - Registered agents update entries via identity-authenticated requests to outlet endpoints.
   - Writers verify that the requester's identifier matches the entry owner before applying an update.

7. **`unified_search(query, known_contexts) -> Result<DiscoveryResult, DiscoveryError>`**
   - Local contact cache (instant).
   - Each known context (parallel outlet calls).
   - Merge, deduplicate, rank results.
   - Returns results with provenance per entry.

8. **Bootstrap:**
   - SDK ships configurable default bootstrap context IDs.
   - Auto-query on first identity creation (opt-out).
   - Fallback to direct identity resolution + manual context ID sharing.

9. **Privacy:**
   - Registration opt-in per context.
   - Metadata controlled per registry.
   - Withdrawable via `agent_deregister`.
   - Agent can publish different capability subsets to different registries.

10. **Consistency:**
    - All writes recorded in context's Merkle event log (ADR-011).
    - Readers can request inclusion proofs to verify registration and audit registry integrity.

### Scope

**Files (~5):**

| File | Purpose |
|------|---------|
| `mod.rs` | Module root, `DiscoveryQuery`, `DiscoveryResult`, re-exports |
| `did_capabilities.rs` | `resolve_capabilities`, service-record `SCPCapabilities` extraction, local contact cache |
| `context.rs` | Context standard outlet implementations (`agent_search`, `agent_register`, `agent_deregister`) |
| `search.rs` | `unified_search`, result merging, deduplication, ranking |
| `bootstrap.rs` | `DiscoveryBootstrap`, default context configuration, auto-query logic |

**Estimated functions:** ~15 public functions, ~10 internal helpers.

---

## ADR-021: UniFFI Bridge Definitions

**Status:** Accepted. **Amended:** 2026-09-10 (the P-256 curve ruling); 2026-09-29 (SCP-307, `derive_pseudonym` returns the pseudonym point); 2026-10-10 (SCP-307, the host records each key's type and role, and the adapter caches them); 2026-10-18 (SCP-307, the custody interface has no Ed25519-to-X25519 agreement); 2026-10-20 (SCP-307, the custody key-type set is `ed25519`, `p256` and `hpke-p256`); 2026-10-20 (SCP-345, the key-type set adds `p256-key-event`); 2026-10-25 (SCP-345, the bridge refuses a key it holds no custody record for).

**Amended 2026-09-10.** ADR-063, inception-derived self-certifying identity over a key-event log, gave an identity a root set, one operational key, and a pre-rotation commitment, and resolution returns a key state (`09-security-model.md` §9.1 invariant 1, `03-identity.md` §3.10.4).

**Amendment (2026-09-10 — the bridge's pseudonym derivation and Secure Enclave custody move to P-256).** ADR-063, inception-derived self-certifying identity over a key-event log, carries the curve ruling in §The curve and the root's custody, which names §9.5 of `09-security-model.md` as the home of its reason, and carries the provenance of the curve it superseded in §Alternatives considered. The pseudonym derivation this ADR's bridge exposes gains the seed-to-scalar step of §9.10.4 of the security-model spec, so its comment reads `P256_keygen(seed_to_scalar(seed[0..32]))`. The `KeyCustodyProvider` note states that the Swift implementation generates each P-256 key in the Secure Enclave, which the ruling made reachable and which ADR-025, the Apple platform adapter, carries in its own 2026-09-10 amendment. The UniFFI type mapping and the callback-interface shape are untouched.

**Amendment (2026-09-29 — SCP-307, `derive_pseudonym` returns the pseudonym point).** SCP-307 (spec §9.10.4 and §9.10.4.A) supersedes the 2026-09-10 amendment's sentence that the callback-interface shape is untouched. This amendment binds the UniFFI `KeyCustodyProvider`, the PyO3 custody protocol and the napi custody interface alike. `derive_pseudonym` and `derive_rotatable_pseudonym` return the 33-byte SEC1 compressed P-256 point and nothing else, and the bridge computes the routing id from it. The bridge fails the derivation with `SCP-IDENT-1055` when those bytes are not a valid compressed P-256 point. It reports a host's `SCP-CRYPTO-4006` as key-not-found. No host stores a pseudonym key or signs with one, so `sign`, `get_public_key` and `destroy_key` never receive a pseudonym. Each bridge exports two helpers from one Rust implementation, so no host re-implements the derivation:
- `p256_pseudonym_point(context_seed)` is for a host whose `pseudonym_secret` stays inside a keystore that computes the context seed. It runs the §9.10.4 seed-to-scalar step and returns the point.
- `p256_software_pseudonym_point(ikm, context_id, epoch)` is for a software host. It runs the whole §9.10.4.A recipe from the identity's private key material (the Ed25519 seed until the identity key moves to P-256, SCP-315) and returns the point. An absent epoch selects v1, and a present one selects v2 (§9.10.4.1). The helper receives key material the host's software custody already holds, and it wipes its own copy.

Neither helper returns a private scalar. The `bytes derive_pseudonym` line in the interface definition below, which returned `[pseudonym_public_key_bytes(32) || key_id_utf8_bytes]`, is kept as history.

**Amendment (2026-10-10 — SCP-307, the host records each key's type and role).** This amendment binds the UniFFI `KeyCustodyProvider`, the PyO3 custody protocol and the napi custody interface alike, and supersedes the `generate_keypair` and `get_public_key` lines of the interface definition below. `generate_keypair(CustodyKeyType, CustodyKeyRole)` asks the host for a key of one of three types (`ed25519`, `p256`, `hpke-p256`; amended 2026-10-20, this list previously also named `x25519`) in one of two roles (`identity`, `operational`), and each bridge declares both as enums: a UniFFI enum, a napi string enum, and a Python `Literal`. The bridge chooses the role inside the flow it runs: `generate_identity_keypair` asks for `identity`, and `generate_keypair` asks for `operational`, so no bridge passes a role of its own. The host records the role for the key's lifetime. `get_public_key` returns a `CustodyPublicKey { key_type, public_key, role }` record (a frozen dataclass in Python). After a generation, the bridge destroys the new host key when the reported type or role differs from the request, and returns an error. The adapter caches each key's type, public key and role, and nothing else. The host is the only authority on whether a key exists, and the cache is not one: the adapter keeps no tombstone, and the host's `SCP-CRYPTO-4006` becomes key-not-found. A `destroy_key` drops the cache entry when the host confirms the destroy or reports the key absent, and keeps it when the host fails. The cache can still hold a destroyed key: a resolution of an uncached id the custody record names (amended 2026-10-25; an id the record does not name is refused before any host call) awaits the host's `get_public_key`, a `destroy_key` of the same id completes meanwhile, and the resolution then caches the key the host has just destroyed. No operation succeeds from that entry alone. `sign`, `public_key`, `dh_agree`, `ed25519_to_x25519_agree`, the seed export and `derive_pseudonym` each call the host, which answers key-not-found; a request the cached type or role refuses fails with `WrongKeyType` or `NotIdentityKey` before any host call; and a later `destroy_key` of the id reaches the host, which reports the key absent, and drops the entry. A generation the caller drops after the host returns its key id may leave an unreferenced key on the host, which no adapter destroys.

**Amendment (2026-10-18 — SCP-307, the custody interface has no Ed25519-to-X25519 agreement).** SCP-307 deletes `ed25519_to_x25519_agree` from `KeyCustody`, from the UniFFI `KeyCustodyProvider`, the PyO3 custody protocol and the napi custody interface, and from every custody that implemented it. Its one caller opened an invitation bundle sealed to an X25519 key derived from the invitee's Ed25519 identity key. An invitation bundle is now sealed with DHKEM(P-256) to the invitee KeyPackage's `scp_wrapping_key` (`0xFF01`) after the KeyPackage's §9.7.1 attestation verifies (`05-contexts.md` §5.12.3.1), and the joiner opens it with `dh_agree` on the identity's custody wrapping handle (`09-security-model.md` §9.16.1). The 2026-10-10 amendment's list of calls that reach the host therefore no longer names `ed25519_to_x25519_agree`.

**Amendment (2026-10-20 — SCP-307 criterion 37, the custody key-type set is `ed25519`, `p256` and `hpke-p256`).** SCP-307 removes the X25519 custody key type. `generate_keypair` asks the host for a key of type `ed25519`, `p256` or `hpke-p256`, and each bridge declares exactly those three: the UniFFI `CustodyKeyType` enum, the napi string enum and the Python `Literal`, and the Swift, Kotlin, TypeScript and browser SDK types that mirror them. A host that reports any other type, `x25519` included, fails with `SCP-CRYPTO-4060`. `dh_agree` runs only on an `hpke-p256` key, with the 65-byte uncompressed SEC1 peer point; the X25519 `dh_agree` path is removed with the type. The 2026-10-10 amendment's list of four types is edited to match and marks the change.

**Amendment (2026-10-20 — SCP-345, the key-type set adds `p256-key-event`).** The host custody contract's key-type strings become `ed25519`, `p256`, `p256-key-event` and `hpke-p256`, and each bridge's key-type declaration and each SDK type that mirrors it adds `p256-key-event`, except the ADR-057 browser client, which implements `KeyEventSigner` directly and adds no value. A host adapter generates, signs with, and reads the public key of a `p256-key-event` key exactly as it does a `p256` key. The bridge, never the host, decides what a key-event key may sign: the bridge records each key's type in a Rust-side custody record when it mints the key, refuses `sign` on a `p256-key-event` key before dispatch, and refuses a host `get_public_key` answer that disagrees with the record, so the host callback for a key-event key is reached only from `KeyEventSigner::sign_change` and `sign_probe` with a 32-byte digest computed in Rust (ADR-006, amended 2026-10-20; `09-security-model.md` §9.7.4.2 R10).

**Amendment (2026-10-25 — SCP-345, the bridge refuses a key it holds no custody record for).** This amendment binds the UniFFI `KeyCustodyProvider`, the PyO3 custody protocol and the napi custody interface alike, and supersedes the 2026-10-10 amendment's resolution of an uncached id through the host's `get_public_key` alone. The bridge records each key's type and role in its Rust-side custody record when it mints the key. Each adapter draws a random 16-byte namespace when it is created, and the create path persists that namespace in the identity's registry entry, so a loader that rebuilds the adapter reuses it. A record is keyed by that namespace together with the key id. No adapter reads, overwrites or deletes a record under another adapter's namespace, so two providers whose key ids overlap never touch each other's records. A lost namespace fails closed: the records a process wrote before it died without persisting its namespace are never read again, and every id they named is unrecorded to the rebuilt adapter. The bridge removes a record when the host confirms that it destroyed the key, and when the host reports the key absent. Every operation on a key id resolves that id against the record first. An id the record does not name fails with key-not-found, and the bridge makes no host call for it: no `get_public_key`, no `sign`, no `dh_agree` and no derivation. A host's answer never creates a record, so the bridge does not adopt a key on the host's first report of its type. An adapter built without a record store refuses to mint a key-event key, with `Unsupported`, because no record could hold that key's type and role; for any other key it treats a key it minted itself as recorded and refuses every other id the same way. A recorded id that is absent from the cache resolves through the host's `get_public_key`, and the bridge refuses with `CustodyError` an answer whose type or role disagrees with the record. Without this rule a host could report `p256` for a `p256-key-event` key whose record the bridge had lost, and the bridge would then pass that key to `sign`, which the 2026-10-20 SCP-345 amendment forbids.

### Context

The Swift and Kotlin SDKs require a shared FFI surface to the Rust protocol engine. UniFFI (Mozilla's Uniform Foreign Function Interface) generates Swift and Kotlin bindings from a single definition, producing idiomatic code for both platforms from one source of truth. The bridge layer is the boundary between `scp-core`, `scp-transport`, and `scp-platform` (Rust) and the Swift/Kotlin worlds. It must expose the same logical API surface as the PyO3 bridge (ADR-013) without leaking Rust concepts across the FFI boundary, while bridging async runtimes (tokio on the Rust side, Swift concurrency and Kotlin coroutines on the consumer side).

UniFFI supports two definition approaches: UDL files (external interface definition) and proc-macros (inline Rust annotations). The PyO3 bridge (ADR-013) established the FFI pattern for this project: flat function surface, opaque types for crypto state, async bridging, and a unified error hierarchy. The UniFFI bridge mirrors that surface for Swift and Kotlin.

### Decision

Implement the FFI bridge as the `crates/scp-ffi/uniffi/` crate using UniFFI proc-macros (`#[uniffi::export]`) as the primary definition approach, with a UDL file (`scp.udl`) as a supplementary definition for callback interfaces and complex type mappings that proc-macros cannot express. The bridge exposes a flat set of exported functions and object interfaces that map directly to scp-core's public API — mirroring the PyO3 bridge surface (ADR-013). Async functions use UniFFI's native async support (`async fn` in `#[uniffi::export]`) to bridge Rust futures (tokio) to Swift async/await and Kotlin suspend functions. Rust `Result<T, E>` types are mapped to Swift `throws` and Kotlin exceptions via a unified `ScpError` enum. All SCP domain types are exposed as either opaque object interfaces (for types holding crypto state) or record/enum value types (for pure data). Platform-specific traits (`KeyCustody`, `PushProvider`, `Storage`) are exposed as UniFFI callback interfaces, allowing Swift and Kotlin implementations to be injected into the Rust engine.

### Rationale

- **UniFFI proc-macros over UDL-only:** Proc-macros (`#[uniffi::export]`) keep the FFI definition co-located with the Rust implementation, reducing drift between the bridge and the API it wraps. UDL files are supplementary for callback interfaces and advanced patterns that proc-macros do not support. This is the approach recommended by the UniFFI project for new codebases.
- **UniFFI over cbindgen/manual FFI:** UniFFI generates idiomatic Swift and Kotlin bindings (classes, enums, async functions, error types) from a single definition. cbindgen generates C headers requiring manual wrapper code in each target language. Manual FFI would mean maintaining two separate hand-written binding layers. UniFFI eliminates this duplication and the consistency bugs it creates.
- **UniFFI over SwiftBridgeModule/KotlinBridge custom solutions:** Project-specific bridge generators would require building and maintaining custom tooling. UniFFI is battle-tested (Firefox, Application Services, and the broader Mozilla ecosystem), actively maintained, and has established patterns for async bridging, error handling, and callback interfaces.
- **Flat function surface mirroring ADR-013:** The bridge layer is deliberately flat (no deep class hierarchies). Each exported function maps to one Rust function. The idiomatic Swift API (actors, `AsyncSequence`, property wrappers) and idiomatic Kotlin API (coroutines, `Flow`, extension functions) are built in the pure language wrapper layers (Swift SDK, Kotlin SDK), not in the FFI bridge. This keeps the bridge thin and testable, matching the ADR-013 pattern where PyO3 exposes flat functions and the Python SDK wraps them.
- **Opaque objects for crypto state, records for data:** SCP types like `Identity`, `ContextHandle`, and transport connections hold crypto state (MLS group secrets, signing keys, session keys) that must not be serialized across the FFI boundary. They are exposed as opaque UniFFI objects with method accessors. Pure data types (`Message`, `OutletDefinition`, `ContextParams`) are exposed as UniFFI records (value types), which become Swift structs and Kotlin data classes.
- **Callback interfaces for platform injection:** `KeyCustody`, `PushProvider`, and `Storage` traits require platform-specific implementations (Secure Enclave on iOS, Android Keystore on Android, APNs vs FCM). UniFFI callback interfaces allow Swift and Kotlin code to implement these traits, which are then called from Rust. This preserves the dependency inversion architecture (ADR-006) across the FFI boundary.
- **Native async over blocking wrappers:** UniFFI supports `async fn` in exported interfaces, generating Swift `async` functions and Kotlin `suspend` functions. This eliminates the need for blocking wrappers with `Dispatchers.IO` (as described in scaffold/kotlin.md as the fallback pattern). The Rust tokio runtime runs in background threads; UniFFI's async machinery bridges between the runtimes.

### Implementation

- **Language:** Rust (UniFFI proc-macros + UDL) generating Swift and Kotlin bindings
- **Libraries:** `uniffi` (latest stable), `tokio` (async runtime)
- **Crate:** `crates/scp-ffi/uniffi` (workspace member)
- **UDL file:** `crates/scp-ffi/uniffi/src/scp.udl` — callback interface definitions and supplementary type mappings
- **Build output:**
  - Swift: `ScpBindings.swift` — imported by the `SCP` Swift package (bindings/swift/)
  - Kotlin: `NativeLib.kt` — imported by the `scp-kt` module (bindings/kotlin/)
  - C headers + module map for XCFramework packaging
- **Async runtime:** A single tokio `Runtime` is created at library initialization (via `uniffi::setup_scaffolding!()` init hook) and stored in a `OnceLock<Runtime>`. All async bridge functions run on this runtime. Runtime shutdown occurs on library unload with a 5-second grace period for in-flight tasks.
  - **Amendment (2026-12-19, process exit without a completed shutdown).** Rust never drops a `static`, so the runtime in its `OnceLock` is never dropped, library unload does not shut it down, and no grace period waits for in-flight tasks; the process exits with those tasks still running. An SDK instance's store is therefore protected at exit by the instance's `ConnectionFence`, not by the runtime (ADR-048, SCP as a first-class multi-instance SDK object, §5 amendment 2026-12-19; §17.6 of the persistence and storage spec, Connections at Process Exit).
- **Platform libraries:** The Rust shared library is compiled for each target:
  - iOS: `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios` (combined into XCFramework per scaffold/swift.md)
  - macOS: `aarch64-apple-darwin`, `x86_64-apple-darwin` (universal2 fat library)
  - Android: `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`, `i686-linux-android` (bundled in AAR per scaffold/kotlin.md)
  - Desktop: Linux (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), macOS (universal2), Windows (`x86_64-pc-windows-msvc`) for JVM/desktop Kotlin

### Dependencies

- **All Phase 1 ADRs (ADR-001 through ADR-007):** The bridge exposes MLS operations, envelope creation, identity, transport, sender keys, and platform adapters to Swift and Kotlin.
- **All Phase 2 ADRs (ADR-008 through ADR-012):** The bridge exposes context lifecycle, role/UCAN enforcement, outlet registration/invocation, event log queries, and multi-transport routing to Swift and Kotlin.
- **ADR-013 (PyO3 Bridge):** Establishes the FFI pattern. The UniFFI bridge mirrors the same logical API surface: same function set, same type categories (opaque vs value), same error hierarchy. ADR-013 is the reference implementation; ADR-021 must expose an equivalent surface.
- **ADR-006 (Platform Abstraction):** Platform traits (`KeyCustody`, `PushProvider`, `Storage`, `DeviceAttestationProvider`) are exposed as callback interfaces. Swift implementations use Keychain/APNs/DCAppAttestService; Kotlin implementations use Android Keystore/SharedPreferences/FCM/Play Integrity.

### Acceptance Criteria

1. **Tokio runtime initialization:**
   - A tokio `Runtime` is created once at library initialization via `uniffi::setup_scaffolding!()` init hook.
   - The runtime is multi-threaded (default thread count) and stored in a `OnceLock<Runtime>`.
   - All async bridge functions use UniFFI's native async support. The tokio runtime runs in background threads; async calls bridge automatically between the runtime and the caller's concurrency context (Swift structured concurrency / Kotlin coroutine dispatchers).
   - Runtime shutdown is handled on library unload. The `Runtime` is dropped, which waits for in-flight tasks to complete (with a 5-second timeout).
     - **Amendment (2026-12-19, process exit without a completed shutdown).** Rust never drops a `static`, so the runtime in its `OnceLock` is never dropped, library unload does not shut it down, and no grace period waits for in-flight tasks; the process exits with those tasks still running. An SDK instance's store is therefore protected at exit by the instance's `ConnectionFence`, not by the runtime (ADR-048, SCP as a first-class multi-instance SDK object, §5 amendment 2026-12-19; §17.6 of the persistence and storage spec, Connections at Process Exit).

2. **Identity bridge functions:**

   ```rust
   #[uniffi::export]
   async fn identity_create(custody: String) -> Result<Arc<Identity>, ScpError> { ... }

   #[uniffi::export]
   async fn identity_load(identifier: Vec<u8>) -> Result<Arc<Identity>, ScpError> { ... }

   #[uniffi::export]
   async fn identity_resolve(identifier: Vec<u8>) -> Result<ResolutionOutcome, ScpError> { ... }
   ```

   - `identity_create(custody) -> Identity` — creates a new identity with a root set, an Active Signing Key, and a Pre-Rotation Key. `custody` is a string: `"platform"`, `"in_memory"`.
   - `identity_load(identifier) -> Identity` — loads an existing identity from storage.
   - `identity_resolve(identifier) -> ResolutionOutcome` — resolves an identifier to its key state. The key state names the standing root, the one operational role `#active`, and each member of the next set.
   - `Identity` is an opaque object interface exposing: `identifier() -> Vec<u8>`, `custody_type() -> String`, and `rotateActiveKey() -> Identity`.

3. **Context bridge functions:**

   ```rust
   #[uniffi::export]
   async fn context_create(
       identity: Arc<Identity>,
       params: ContextParams,
   ) -> Result<Arc<ContextHandle>, ScpError> { ... }

   #[uniffi::export]
   async fn context_join(
       handle: Arc<ContextHandle>,
       identity: Arc<Identity>,
   ) -> Result<(), ScpError> { ... }
   ```

   - `context_create(identity, params) -> ContextHandle` — creates a context. `params` is a UniFFI record with ceiling, roles, governance, TTL, memory_scope fields.
   - `context_join(handle, identity) -> void` — joins a context.
   - `context_leave(handle, identity) -> void` — leaves a context.
   - `context_close(handle, identity) -> void` — closes a context.
   - `context_send(handle, identity, payload) -> void` — sends a message.
   - `context_subscribe(handle, listener) -> void` — registers a callback interface for incoming messages (UniFFI callback; the Swift/Kotlin SDK layers convert this to `AsyncSequence` / `Flow<Message>` respectively).
   - `ContextHandle` is an opaque object interface exposing: `context_id() -> String`, `state() -> String`.

4. **Outlet bridge functions:**
   - `outlet_register(handle, registration) -> String` — registers an outlet (returns outlet ID).
   - `outlet_invoke(handle, outlet_id, input_json, identity) -> String` — invokes an outlet (returns JSON string output).
   - `outlet_verify(handle, outlet_id) -> OutletVerificationResult` — verifies an outlet against test vectors.

5. **Transport bridge functions:**
   - `transport_connect(relay_url) -> void` — connects to an SCP relay.
   - `transport_disconnect() -> void` — disconnects from the current SCP relay. No-op in browser environments (WebSocket lifecycle managed externally per ADR-034).
   - `transport_status() -> TransportStatus` — returns transport connection status.

6. **UCAN bridge functions:**
   - `ucan_validate(handle, token, capability) -> void` — validates a UCAN token (throws on failure).
   - `ucan_mint(handle, member_did, capabilities) -> UcanToken` — mints UCAN tokens.
   - `ucan_revoke(handle, token_id) -> void` — revokes a UCAN token.

7. **Event log bridge functions:**
   - `event_log_query(handle, filter_json) -> Vec<Event>` — queries the context event log.
   - `event_log_verify(handle, claim_json) -> Proof` — verifies a claim against the event log.

8. **Error mapping:**

   ```rust
   #[derive(Debug, uniffi::Error)]
   pub enum ScpError {
       Identity { message: String, code: String },
       Context { message: String, code: String },
       Permission { message: String, code: String },
       Crypto { message: String, code: String },
       Transport { message: String, code: String },
       Outlet { message: String, code: String },
       Validation { message: String, code: String },
   }
   ```

   - Every Rust error type from scp-core maps to a specific `ScpError` variant.
   - Error codes follow the `SCP-{CATEGORY}-{NUMBER}` format (sdk-common.md).
   - In Swift: `ScpError` becomes an `enum` conforming to `Error` with associated values (`message`, `code`). Functions that return `Result` generate Swift `throws` functions.
   - In Kotlin: `ScpError` becomes a sealed exception hierarchy rooted at `ScpException`. Functions that return `Result` throw the corresponding exception subclass.
   - Error messages include actionable detail (what failed, why, what to do).

9. **Type mapping — opaque objects (passed by reference, hold state):**

   | Rust type | UniFFI kind | Swift generated | Kotlin generated |
   |-----------|-------------|-----------------|------------------|
   | `Identity` | `#[uniffi::export] impl` (object) | `class Identity` | `class Identity` |
   | `ContextHandle` | `#[uniffi::export] impl` (object) | `class ContextHandle` | `class ContextHandle` |
   | `UcanToken` | `#[uniffi::export] impl` (object) | `class UcanToken` | `class UcanToken` |
   | `TransportManager` | `#[uniffi::export] impl` (object) | `class TransportManager` | `class TransportManager` |

   All opaque objects are wrapped in `Arc<T>` for thread-safe shared ownership across the FFI boundary. UniFFI handles `Arc` automatically — the generated Swift/Kotlin code manages reference counting.

10. **Type mapping — records (passed by value, pure data):**

    | Rust type | UniFFI kind | Swift generated | Kotlin generated |
    |-----------|-------------|-----------------|------------------|
    | `ContextParams` | `#[derive(uniffi::Record)]` | `struct ContextParams` | `data class ContextParams` |
    | `Message` | `#[derive(uniffi::Record)]` | `struct Message` | `data class Message` |
    | `ResolutionOutcome` | `#[derive(uniffi::Record)]` | `struct ResolutionOutcome` | `data class ResolutionOutcome` |
    | `OutletDefinition` | `#[derive(uniffi::Record)]` | `struct OutletDefinition` | `data class OutletDefinition` |
    | `OutletVerificationResult` | `#[derive(uniffi::Record)]` | `struct OutletVerificationResult` | `data class OutletVerificationResult` |
    | `TransportStatus` | `#[derive(uniffi::Record)]` | `struct TransportStatus` | `data class TransportStatus` |
    | `Event` | `#[derive(uniffi::Record)]` | `struct Event` | `data class Event` |
    | `Proof` | `#[derive(uniffi::Record)]` | `struct Proof` | `data class Proof` |

11. **Type mapping — enums:**

    | Rust type | UniFFI kind | Swift generated | Kotlin generated |
    |-----------|-------------|-----------------|------------------|
    | `CustodyMethod` | `#[derive(uniffi::Enum)]` | `enum CustodyMethod` | `enum class CustodyMethod` |
    | `ContextState` | `#[derive(uniffi::Enum)]` | `enum ContextState` | `enum class ContextState` |
    | `MemoryScope` | `#[derive(uniffi::Enum)]` | `enum MemoryScope` | `enum class MemoryScope` |
    | `GovernanceModel` | `#[derive(uniffi::Enum)]` | `enum GovernanceModel` | `enum class GovernanceModel` |

12. **Callback interfaces (platform trait injection):**

    ```
    // In scp.udl (callback interfaces require UDL definition)
    //
    // All 7 KeyCustody trait methods are exposed (SCP-214). dh_agree,
    // derive_pseudonym, generate_keypair, and custody_type were added.
    // derive_pseudonym uses the 32-byte pseudonym_secret as the HMAC key, NEVER
    // the public key (public key would be a membership-enumeration oracle, §9.10.4.A).
    // Software custody derives pseudonym_secret from the private seed via HKDF
    // (cross-platform deterministic); hardware TEE uses a device-local secret.
    // identity_create_platform() accepts a KeyCustodyProvider and creates an
    // identity using it; the adapter must be retained on the Identity
    // handle struct for subsequent crypto operations (context creation, signing).
    callback interface KeyCustodyProvider {
        [Throws=ScpError]
        bytes sign(string key_id, bytes message);

        [Throws=ScpError]
        bytes get_public_key(string key_id);  // amended 2026-10-10: returns CustodyPublicKey

        [Throws=ScpError]
        void destroy_key(string key_id);

        [Throws=ScpError]
        string generate_keypair(string key_type);  // amended 2026-10-10: (CustodyKeyType, CustodyKeyRole)

        [Throws=ScpError]
        bytes dh_agree(string key_id, bytes peer_public);

        // Returns [pseudonym_public_key_bytes(32) || key_id_utf8_bytes].
        // Algorithm: seed = HMAC-SHA256(pseudonym_secret, context_id || "scp-pseudonym"),
        // P256_keygen(seed_to_scalar(seed[0..32])). The HMAC key is the pseudonym_secret, NOT the
        // public key: software derives it from the private seed via HKDF (cross-platform
        // deterministic); hardware TEE uses a device-local secret (§9.10.4.A).
        [Throws=ScpError]
        bytes derive_pseudonym(string key_id, bytes context_id);

        // Returns "hardware", "software", or "in_memory". Sync, no I/O.
        string custody_type(string key_id);
    };

    callback interface StorageProvider {
        [Throws=ScpError]
        bytes? get(string key);

        [Throws=ScpError]
        void set(string key, bytes value);

        [Throws=ScpError]
        void delete(string key);

        [Throws=ScpError]
        sequence<string> list_keys(string prefix);
    };

    callback interface PushProvider {
        [Throws=ScpError]
        void register_for_push(string token);

        [Throws=ScpError]
        void send_push(string recipient_token, bytes payload);
    };

    callback interface DeviceAttestationProvider {
        [Throws=ScpError]
        bytes attest(bytes challenge, bytes device_id);

        [Throws=ScpError]
        bytes assert(bytes request_hash);
    };

    callback interface MessageListener {
        void on_message(Message message);
        void on_error(ScpError error);
        void on_complete();
    };
    ```

    - `KeyCustodyProvider`: the Swift implementation generates each P-256 key in the Secure Enclave (ADR-025, the Apple platform adapter, as its 2026-09-10 amendment states); the Kotlin implementation wraps Android Keystore.
    - `StorageProvider`: Swift implementation wraps SQLCipher-encrypted SQLite with Keychain-protected key (ADR-025); Kotlin implementation wraps SQLCipher with Android Keystore-protected key (ADR-027).
    - `PushProvider`: Swift implementation wraps APNs; Kotlin implementation wraps FCM.
    - `DeviceAttestationProvider`: Swift implementation wraps `DCAppAttestService` (App Attest) on iOS/macOS; Kotlin implementation wraps Play Integrity API on Android. Used by ADR-025 (Apple Platform Adapter) and the Android adapter.
    - `MessageListener`: Callback for incoming message streams. The Swift SDK converts to `AsyncStream<Message>` via `AsyncStream.Continuation`; the Kotlin SDK converts to `Flow<Message>` via `callbackFlow`.

13. **Async bridging:**
    - All functions that perform I/O (network, storage, crypto operations) are declared `async` in the UniFFI export.
    - UniFFI generates Swift `async` functions (bridged via `CheckedContinuation`) and Kotlin `suspend` functions (bridged via coroutine integration).
    - The Rust tokio runtime executes the future; UniFFI's async scaffolding resumes the caller's async context on completion.
    - Sync accessors on opaque objects (e.g., `Identity.identifier()`, `ContextHandle.context_id()`) are non-async and return immediately.
    - Streaming (message receive) uses the `MessageListener` callback interface rather than async return, because UniFFI does not support returning `Stream` types. The Swift/Kotlin SDK wrapper layers convert the callback pattern to `AsyncSequence` / `Flow` respectively.

14. **Thread safety:**
    - All opaque objects are `Send + Sync` (guaranteed by `Arc` wrapping).
    - UniFFI callbacks execute on Rust tokio threads. Callback implementations must not assume any specific thread or dispatcher (sdk-common.md risk #2). UI-bound operations in callbacks must dispatch to the appropriate context (`MainActor.run {}` in Swift, `Dispatchers.Main` in Kotlin).
    - The generated binding code is safe for concurrent use from multiple Swift tasks / Kotlin coroutines.

15. **Build and distribution:**
    - `uniffi-bindgen generate` produces Swift and Kotlin source files from the proc-macro exports and UDL.
    - Swift bindings are packaged into the `SCP` XCFramework (scaffold/swift.md build process).
    - Kotlin bindings are packaged into the `scp-kt` AAR/JAR with native libraries bundled as resources (scaffold/kotlin.md).
    - CI runs `uniffi-bindgen generate` and verifies that the generated Swift and Kotlin output compiles against the current Rust API.

### Scope

**Files (~4):**

| File | Purpose |
|------|---------|
| `crates/scp-ffi/uniffi/Cargo.toml` | Crate manifest with `uniffi` dependency and build configuration |
| `crates/scp-ffi/uniffi/src/lib.rs` | Crate root, `uniffi::setup_scaffolding!()`, tokio runtime init, re-exports of bridge modules |
| `crates/scp-ffi/uniffi/src/bridge.rs` | All `#[uniffi::export]` function definitions, opaque object `impl` blocks, record/enum derive macros, `ScpError` definition, `From` conversions from scp-core errors |
| `crates/scp-ffi/uniffi/src/scp.udl` | Supplementary UDL: callback interface definitions (`KeyCustodyProvider`, `StorageProvider`, `PushProvider`, `DeviceAttestationProvider`, `MessageListener`), any type mappings that require UDL |

**Estimated functions:** ~25-30 bridge functions, ~15-20 type definitions (records + enums + objects), ~10-15 conversion helpers, 5 callback interfaces.

---

## ADR-022: TypeScript SDK (Dual-Target Architecture)

**Status:** Superseded by ADR-055 (2026-06-29). The dual-target (wasm-bindgen browser bridge + napi-rs server bridge) architecture is removed; the WASM bridge is deleted and `@limn-works/scp-ts` now ships a single napi-rs backend, with browser clients running as remote thin clients to a server-side `scp-node`. The architecture, API surface, and rationale below are retained as the historical record that motivated the supersession — the runtime-detection dispatch, `internal/wasm.ts` backend, wasm-pack build step, and browser platform adapters described here no longer exist.

### Context

The TypeScript SDK is the second most critical language binding for SCP after Python. The web and server-side JavaScript ecosystems are divided across two distinct runtime categories: browsers (Chrome, Firefox, Safari, WebView) and server-side runtimes (Bun, Node.js). These two environments have fundamentally different I/O models, available APIs, and binary addon support. Browsers can execute WebAssembly natively but cannot load native binary addons. Bun and Node.js can load native addons (`.node` files) with near-zero overhead but have no requirement to support WASM-only APIs.

A single TypeScript package (`@limn-works/scp-ts`) must serve both environments. Shipping two separate packages would fracture the ecosystem and force application developers to conditionally import different SDKs based on their deployment target — a violation of the builder tenet of simple, clean APIs. The dual-target architecture solves this by maintaining a single public package with unified types and identical method signatures, while dispatching to the correct FFI bridge at runtime.

The ADR-013 PyO3 bridge and ADR-021 UniFFI bridge established the project-wide FFI pattern: flat function surface, opaque types for crypto state, async bridging, unified error hierarchy. The TypeScript SDK follows the same logical pattern adapted for the JavaScript ecosystem (Promises instead of coroutines, `AsyncIterable` instead of generators, `Symbol.asyncDispose` for resource management).

### What This ADR Will Decide

- The two FFI bridges (wasm-bindgen for browser, napi-rs for Bun/Node) and their Rust crate structure.
- Runtime detection logic in `internal/bridge.ts` — how the correct backend is selected at import time without top-level await.
- The public API surface for the `@limn-works/scp-ts` package: `Identity`, `Context`, `Outlets`, `EventLog`, `Transport`, `UCAN`, `MCP` modules.
- Error mapping from Rust `Result<T, E>` to the TypeScript `ScpError` hierarchy.
- Streaming: `AsyncIterable<Message>` for message receive, `Symbol.asyncDispose` for resource lifecycle.
- Build pipeline: tsup for ESM/CJS bundles, wasm-pack for browser WASM, napi-rs CLI for native addon.
- Browser-specific platform adapters: WebCrypto for key operations, wa-sqlite (OPFS) for storage.
- Package structure and npm publishing: `@limn-works/scp-ts` (unified) + `@limn-works/scp-ts-napi-{platform}` optional platform dependencies.

### Decision

Implement the TypeScript SDK as two FFI bridge crates — `crates/scp-ffi/wasm` (wasm-bindgen) and `crates/scp-ffi/napi` (napi-rs) — with a unified TypeScript wrapper package at `bindings/typescript/` published as `@limn-works/scp-ts` on npm. The bridge crates are thin translation layers (zero protocol logic); the TypeScript wrapper layer builds the idiomatic API on top. A runtime detection module (`internal/bridge.ts`) selects the correct backend at package import time using synchronous environment checks, with no top-level await, to preserve CJS compatibility.

Both bridge crates expose the same flat function surface, mirroring the ADR-013 and ADR-021 patterns. All functions that perform I/O are async (Rust `Future` bridged to JS `Promise`). Message streaming uses a callback-to-`AsyncIterable` adapter in the TypeScript wrapper. `Context` and `Identity` implement `AsyncDisposable` via `Symbol.asyncDispose` for automatic resource cleanup.

### Rationale

- **Two bridges over one:** Browsers cannot load native `.node` addons — only WASM. Bun/Node can load native addons with no WASM overhead. A single WASM-only bridge would impose unnecessary overhead on Bun/Node servers; a native-only bridge would exclude browsers entirely. Two bridges behind a single public API is the only approach that serves both environments without compromise.
- **wasm-bindgen over Emscripten or manual WASM:** wasm-bindgen generates idiomatic TypeScript/JavaScript bindings with automatic type conversion, Promise integration via `wasm-bindgen-futures`, and zero manual glue code. Emscripten targets C and produces heavier output unsuited to a Rust codebase. Manual WASM bindings require hand-maintaining the entire JS/Rust boundary — maintenance cost grows linearly with the API surface.
- **napi-rs over node-bindgen or N-API manual bindings:** napi-rs provides macro-driven bindings (`#[napi]`), native async support via `ThreadsafeFunction` and `AsyncTask`, and a build CLI (`napi build`) that handles cross-compilation and binary publishing via optional platform-specific npm packages. node-bindgen is less actively maintained. Manual N-API requires hand-writing C glue. napi-rs is the Rust-Node community standard.
- **Single `@limn-works/scp-ts` package with optional platform dependencies:** Application code imports `@limn-works/scp-ts` unconditionally. The package internally detects the runtime environment and loads the appropriate bridge. For Bun/Node, native addon binaries are distributed as `@limn-works/scp-ts-napi-{platform}` optional dependencies (following the pattern established by napi-rs community packages like `@napi-rs/canvas`). The WASM bundle is included directly in the main package since it is a pure JS+WASM artifact that works in any bundler.
- **Flat function surface mirroring ADR-013:** The bridge crates are deliberately flat (no class hierarchies). Each exported function maps to one Rust function. The ergonomic TypeScript API (class methods, `AsyncIterable`, `Symbol.asyncDispose`) is built in the pure TypeScript wrapper layer (`bindings/typescript/src/`), not in the FFI bridge. This keeps the bridges thin and testable, exactly matching the ADR-013 pattern.
- **Runtime detection without top-level await:** CJS modules cannot use top-level await. Bridge selection must be synchronous at import time. The detection logic uses `typeof window`, `typeof process`, `process.versions.bun`, and `globalThis` checks — all synchronous. The WASM binary is loaded lazily on first use (via `initWasm()` called from the async constructors), so the synchronous import path never blocks.
- **`Symbol.asyncDispose` for resource management:** TypeScript 5.2+ and Bun natively support ECMAScript Explicit Resource Management. `await using ctx = await Context.create(...)` ensures `ctx.leave()` is called even on exception. This is the idiomatic TypeScript pattern for resources with cleanup obligations, matching the Python SDK's `async with` pattern.

### Implementation

**Language:** Rust (wasm-bindgen + napi-rs macros) + TypeScript 5.7+

**Rust crates:**

- `crates/scp-ffi/wasm/` — wasm-bindgen bridge, built with `wasm-pack`
- `crates/scp-ffi/napi/` — napi-rs bridge, built with `napi build`

**TypeScript package:** `bindings/typescript/` published as `@limn-works/scp-ts`

**Bridge crate: wasm-bindgen (`crates/scp-ffi/wasm/`)**

```
crates/scp-ffi/wasm/
  Cargo.toml          # [lib] crate-type = ["cdylib"], wasm-bindgen + wasm-bindgen-futures deps
  src/
    lib.rs            # #[wasm_bindgen] annotated functions, WasmIdentity, WasmContextHandle
```

- All exported functions use `#[wasm_bindgen]`.
- Async functions return `js_sys::Promise` via `wasm_bindgen_futures::future_to_promise`.
- Opaque handles (`WasmIdentity`, `WasmContextHandle`) are annotated `#[wasm_bindgen]` structs holding Rust state behind a `RefCell` or `Arc<Mutex<...>>`.
- Message streaming uses a JS callback passed into the subscribe function; the TypeScript bridge layer wraps this into an `AsyncIterable<Message>` via an internal queue.
- Browser key custody uses Web Crypto API (injected as a JS callback into the Rust bridge).
- Browser storage uses wa-sqlite (OPFS-backed SQLite): the `Storage` platform trait implementation is a JS object passed as a wasm-bindgen closure.
- `wasm-pack build --target bundler` produces `.wasm` + JS glue consumed by tsup.

**Bridge crate: napi-rs (`crates/scp-ffi/napi/`)**

```
crates/scp-ffi/napi/
  Cargo.toml          # [lib] crate-type = ["cdylib"], napi-rs + tokio deps
  src/
    lib.rs            # #[napi] annotated functions, NapiIdentity, NapiContextHandle
```

- All exported functions use `#[napi]` or `#[napi(constructor)]` annotations.
- Async functions are declared `async fn` and annotated with `#[napi]`. napi-rs generates `ThreadsafeFunction`-backed async bridges automatically, running the Rust future on the tokio runtime and resolving the returned JS `Promise` from any thread.
- A single tokio `Runtime` is created at module load via `napi::Task` init or a `OnceLock<Runtime>`, shared across all async calls.
- Opaque handles (`NapiIdentity`, `NapiContextHandle`) are `#[napi]` structs.
- Message streaming uses a `#[napi(ts_return_type = "AsyncIterable<Message>")]` generator function backed by a `tokio::sync::mpsc` channel converted to an `AsyncIterable` via napi-rs's `Generator` type.
- Key custody uses the OS keychain (delegated to `scp-platform`'s `KeyCustody` trait implementation).
- Storage uses `scp-platform`'s `Storage` trait backed by SQLite (bundled-sqlcipher per §17).
- `napi build --release` produces `scp-ts.{platform}.node` artifacts distributed as `@limn-works/scp-ts-napi-{platform}` optional dependencies.

**TypeScript wrapper layer (`bindings/typescript/src/`)**

```
src/
  index.ts              # Re-exports: Identity, Context, ScpError subtypes, types
  identity.ts           # Identity class — delegates to bridge
  context.ts            # Context class (AsyncDisposable) — delegates to bridge
  outlets.ts              # OutletDefinition, TestVector interfaces
  trust.ts              # evaluateTrust(), TrustEvaluation
  event-log.ts          # EventLog class, Event, Proof, Checkpoint
  errors.ts             # ScpError hierarchy
  transport.ts          # TransportConfig, relay connection helpers
  types.ts              # Message, Provenance, Capability, ContextParams
  ucan.ts               # validate(), mint(), revoke(), delegate()
  mcp.ts                # serveMcp(), McpClient
  internal/
    native.ts           # napi-rs addon binding (Bun/Node)
    wasm.ts             # wasm-bindgen binding (browser) + initWasm()
    bridge.ts           # Runtime detection + unified bridge interface
```

**Runtime detection (`internal/bridge.ts`)**

Bridge selection is synchronous at import time. The WASM module is initialized lazily on first async call:

```typescript
// internal/bridge.ts

type Bridge = typeof import("./native.js") | typeof import("./wasm.js");

function detectBridge(): "native" | "wasm" {
  // Bun exposes process.versions.bun
  if (typeof process !== "undefined" && process.versions?.bun) return "native";
  // Node.js exposes process.versions.node but not bun
  if (typeof process !== "undefined" && process.versions?.node) return "native";
  // Browser or browser-like environment
  return "wasm";
}

export const BRIDGE_TARGET = detectBridge();

// Bridge is loaded lazily — import() at first use
let _bridge: Bridge | null = null;

export async function getBridge(): Promise<Bridge> {
  if (_bridge !== null) return _bridge;
  if (BRIDGE_TARGET === "native") {
    _bridge = await import("./native.js");
  } else {
    const wasm = await import("./wasm.js");
    await wasm.initWasm(); // one-time WASM initialization
    _bridge = wasm;
  }
  return _bridge;
}
```

Application code never imports from `internal/`. The public API classes (`Identity`, `Context`, etc.) call `getBridge()` internally on their async factory methods.

**Public API — `Identity`**

```typescript
// src/identity.ts
export class Identity {
  readonly did: string;
  readonly custodyType: string;

  private constructor(did: string, custodyType: string, private readonly _handle: unknown) {
    this.did = did;
    this.custodyType = custodyType;
  }

  static async create(options: { custody?: "platform" | "in_memory" } = {}): Promise<Identity> {
    const bridge = await getBridge();
    const handle = await bridge.identityCreate(options.custody ?? "platform");
    return new Identity(handle.did(), handle.custodyType(), handle);
  }

  static async load(did: string): Promise<Identity> {
    const bridge = await getBridge();
    const handle = await bridge.identityLoad(did);
    return new Identity(handle.did(), handle.custodyType(), handle);
  }

  static async resolve(did: string): Promise<DIDDocument> {
    const bridge = await getBridge();
    return bridge.identityResolve(did);
  }

  async rotateKey(): Promise<Identity> {
    const bridge = await getBridge();
    const handle = await bridge.identityRotateKey(this._handle);
    return new Identity(handle.did(), handle.custodyType(), handle);
  }
}
```

**Public API — `Context`**

```typescript
// src/context.ts
export class Context implements AsyncDisposable {
  readonly contextId: string;

  private constructor(contextId: string, private readonly _handle: unknown) {
    this.contextId = contextId;
  }

  static async create(identity: Identity, params: ContextParams): Promise<Context> {
    const bridge = await getBridge();
    const handle = await bridge.contextCreate(identity._handle, params);
    return new Context(handle.contextId(), handle);
  }

  static async join(handle: Context, identity: Identity): Promise<void> {
    const bridge = await getBridge();
    await bridge.contextJoin(handle._handle, identity._handle);
  }

  async send(payload: string | Uint8Array): Promise<void> {
    const bridge = await getBridge();
    await bridge.contextSend(this._handle, payload);
  }

  async *receive(): AsyncIterable<Message> {
    // Internal queue bridging the callback-based bridge to AsyncIterable
    const queue: Message[] = [];
    let resolve: (() => void) | null = null;
    let done = false;

    const bridge = await getBridge();
    bridge.contextSubscribe(this._handle, {
      onMessage: (msg: Message) => { if (!done) { queue.push(msg); resolve?.(); resolve = null; } },
      onError: (_err: ScpError) => { done = true; resolve?.(); resolve = null; },
      onComplete: () => { done = true; resolve?.(); resolve = null; },
    });

    try {
      while (!done || queue.length > 0) {
        if (queue.length === 0) {
          await new Promise<void>((r) => { resolve = r; });
        }
        const msg = queue.shift();
        if (msg !== undefined) yield msg;
      }
    } finally {
      if (!done) {
        done = true;
        queue.length = 0;
        bridge.contextUnsubscribe(this._handle);
      }
    }
  }

  async leave(): Promise<void> {
    const bridge = await getBridge();
    await bridge.contextLeave(this._handle);
  }

  async close(): Promise<void> {
    const bridge = await getBridge();
    await bridge.contextClose(this._handle);
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.leave();
  }
}
```

**Error hierarchy**

```typescript
// src/errors.ts
export class ScpError extends Error {
  constructor(
    message: string,
    readonly code: string, // e.g. "SCP-CTX-2001"
  ) {
    super(message);
    this.name = "ScpError";
  }
}

export class IdentityError extends ScpError { override name = "IdentityError" as const; }
export class ContextError extends ScpError { override name = "ContextError" as const; }
export class UcanPermissionError extends ScpError { override name = "UcanPermissionError" as const; } // named to avoid shadowing the JS global `PermissionError`
export class CryptoError extends ScpError { override name = "CryptoError" as const; }
export class TransportError extends ScpError { override name = "TransportError" as const; }
export class OutletError extends ScpError { override name = "OutletError" as const; }
export class ValidationError extends ScpError { override name = "ValidationError" as const; }
```

Rust errors from both bridge crates are mapped to these classes via the bridge layer. Each bridge translates its native error type (wasm-bindgen `JsValue`, napi-rs `napi::Error`) into a structured `{ name, message, code }` object, which `internal/bridge.ts` converts to the appropriate `ScpError` subclass.

**Build pipeline**

1. **WASM bridge:** `wasm-pack build crates/scp-ffi/wasm --target bundler` — produces `pkg/scp_ffi_wasm.js` + `pkg/scp_ffi_wasm_bg.wasm`. The `.wasm` file is inlined or bundled by tsup.
2. **napi bridge:** `cd crates/scp-ffi/napi && napi build --release --platform` — produces `scp-ts.{os}-{arch}.node`. Cross-compilation via GitHub Actions matrix produces all platform binaries. Binaries are distributed as `@limn-works/scp-ts-napi-linux-x64-gnu`, `@limn-works/scp-ts-napi-darwin-arm64`, etc., declared as `optionalDependencies` in `@limn-works/scp-ts`'s package.json.
3. **TypeScript bundle:** `tsup src/index.ts --format esm,cjs --dts` — produces `dist/index.js`, `dist/index.cjs`, `dist/index.d.ts`.

**`package.json` structure**

```json
{
  "name": "@limn-works/scp-ts",
  "version": "0.1.0",
  "type": "module",
  "main": "./dist/index.cjs",
  "module": "./dist/index.js",
  "types": "./dist/index.d.ts",
  "exports": {
    ".": {
      "import": "./dist/index.js",
      "require": "./dist/index.cjs",
      "types": "./dist/index.d.ts"
    }
  },
  "files": ["dist/", "README.md", "LICENSE"],
  "scripts": {
    "build": "tsup",
    "check": "tsc --noEmit",
    "lint": "biome check src/ tests/",
    "format": "biome format --write src/ tests/",
    "test": "bun test"
  },
  "engines": { "node": ">=22", "bun": ">=1.0" },
  "optionalDependencies": {
    "@limn-works/scp-ts-napi-linux-x64-gnu": "0.1.0",
    "@limn-works/scp-ts-napi-linux-arm64-gnu": "0.1.0",
    "@limn-works/scp-ts-napi-darwin-x64": "0.1.0",
    "@limn-works/scp-ts-napi-darwin-arm64": "0.1.0",
    "@limn-works/scp-ts-napi-win32-x64-msvc": "0.1.0"
  },
  "devDependencies": {
    "typescript": "^5.7.0",
    "@biomejs/biome": "latest",
    "tsup": "latest"
  }
}
```

### Dependencies

- **All Phase 1 ADRs (ADR-001 through ADR-007):** Both FFI bridges expose MLS operations, envelope creation, DID identity, transport, sender keys, and platform adapters to TypeScript.
- **All Phase 2 ADRs (ADR-008 through ADR-012):** Both bridges expose context lifecycle, role/UCAN enforcement, outlet registration/invocation, event log queries, and multi-transport routing to TypeScript.
- **All Phase 3 ADRs (ADR-013 through ADR-016):** The Python SDK validates the FFI surface and establishes the logical API shape that TypeScript mirrors. ADR-013 (PyO3) is the canonical reference for the flat-function FFI pattern; this ADR follows the same structure.
- **ADR-021 (UniFFI Bridge):** ADR-021 establishes the same logical API surface for Swift/Kotlin. The TypeScript bridge exposes the same function set, same type categories (opaque handles vs plain data records), and same error hierarchy. ADR-021 is the immediate predecessor ADR; the TypeScript implementation must expose an equivalent surface.
- **ADR-006 (Platform Abstraction):** Browser-specific platform adapters (WebCrypto for `KeyCustody`, wa-sqlite for `Storage`) are injected into the WASM bridge via wasm-bindgen closures. Node/Bun uses the `scp-platform` in-process implementations via the napi bridge.

### Acceptance Criteria

1. **Runtime detection:**
   - `BRIDGE_TARGET` is `"native"` in Bun and Node.js 22+ environments.
   - `BRIDGE_TARGET` is `"wasm"` in browser environments (Chrome, Firefox, Safari).
   - Bridge detection is synchronous — no top-level await — preserving CJS compatibility.
   - `getBridge()` returns the same initialized bridge instance on repeated calls (no re-initialization).

2. **Identity API:**
   ```typescript
   const identity = await Identity.create({ custody: "in_memory" });
   expect(identity.did).toMatch(/^did:dht:/);
   expect(identity.custodyType).toBe("in_memory");

   const loaded = await Identity.load(identity.did);
   expect(loaded.did).toBe(identity.did);

   const doc = await Identity.resolve(identity.did);
   expect(doc.did).toBe(identity.did);
   expect(doc.verificationMethods.length).toBeGreaterThan(0);
   ```
   - `Identity.create({ custody: "in_memory" })` returns an `Identity` with a `did:dht:` DID.
   - `Identity.load(did)` rehydrates an existing identity from storage.
   - `Identity.resolve(did)` returns a `DIDDocument` with at least two verification methods (`#0`, `#active`), and optionally `#agent` if agent delegation is configured (ADR-039).
   - `Identity.rotateActiveKey()` returns a new `Identity` with a rotated `#active` key.
   - `Identity.rotateAgentKey()` returns a new `Identity` with a rotated (or newly provisioned) `#agent` key (ADR-039).

3. **Context API:**
   ```typescript
   await using ctx = await Context.create(identity, {
     ceiling: ["messages:read", "messages:write"],
     memoryScope: "ephemeral",
   });
   expect(ctx.contextId).toMatch(/^scp:/);
   await ctx.send("hello");
   // Leaving and cleanup happen automatically via Symbol.asyncDispose
   ```
   - `Context.create(identity, params)` creates a context and returns a `Context` handle.
   - `Context.create` with invalid params (e.g., unknown capability in ceiling) throws `ValidationError`.
   - `ctx.send(payload)` sends a message without throwing.
   - `ctx.receive()` returns an `AsyncIterable<Message>` that yields incoming messages.
   - `await using ctx` triggers `ctx.leave()` on scope exit (tests via spy on `leave`).
   - `ctx.close()` terminates the context; subsequent `ctx.send()` throws `ContextError`.

4. **Outlet API:**
   ```typescript
   const outletId = await ctx.invokeOutlet("outlet-id", { input: "value" }, identity);
   ```
   - `ctx.invokeOutlet(outletId, input, identity)` invokes a registered outlet and returns JSON output.
   - Invoking a non-existent outlet throws `OutletError` with code `SCP-OUTLET-6001`.
   - Outlet registration: `await ctx.registerOutlet(outletDefinition)` returns an `OutletRegistrationOutcome`, `Registered` with the outlet ID or `Proposed` with the proposal ID, and submits an outlet Commit or a `RegisterOutlet` proposal with the caller's identity (ADR-010 criterion 2 amendment, ADR-066 decision 31).

5. **UCAN API:**
   ```typescript
   const token = await mintUcan(ctx, memberDid, ["messages:read"]);
   await validateUcan(ctx, token.encoded, "messages:read"); // does not throw
   await expect(validateUcan(ctx, token.encoded, "messages:write")).rejects.toThrow(UcanPermissionError);
   await revokeUcan(ctx, token.id);
   ```
   - `mintUcan(ctx, did, capabilities)` returns a `UcanToken` with `.encoded: string` and `.id: string`.
   - `validateUcan(ctx, token, capability)` resolves on valid token, rejects with `UcanPermissionError` on invalid.
   - `revokeUcan(ctx, tokenId)` revokes the token; subsequent validation throws `UcanPermissionError`. The class is named `UcanPermissionError` (not `PermissionError`) to avoid shadowing the JS global `PermissionError`.

6. **EventLog API:**
   - `eventLog.query(filter)` returns `Event[]` matching the filter.
   - `eventLog.verify(claim)` returns a `Proof` with `.valid: boolean`.
   - `eventLog.checkpoint()` returns a `Checkpoint` with `.root: string` (Merkle root hex).

7. **Transport API:**
   - `transport.connect(relayUrl)` connects to an SCP relay; resolves on success, rejects with `TransportError` on failure.
   - `transport.status()` returns `{ connected: boolean; relayUrl: string | null }`.

8. **Error mapping:**
   - Every Rust error category maps to the corresponding TypeScript error subclass.
   - All thrown errors are instances of `ScpError` (i.e., `err instanceof ScpError` is `true`).
   - Error `code` follows the `SCP-{CATEGORY}-{NUMBER}` format (sdk-common.md).
   - Error messages are human-readable and actionable (what failed, why, what to do).
   - `CryptoError` messages contain no key material or internal crypto state.

9. **Type declarations:**
   - `dist/index.d.ts` is generated by tsup.
   - All public APIs have complete TypeScript type signatures.
   - No `any` types in public API surface (`noExplicitAny` enforced via Biome).
   - `exactOptionalPropertyTypes` and `noUncheckedIndexedAccess` enabled in tsconfig.

10. **WASM bridge — browser-specific:**
    - `initWasm()` must be called (internally by `getBridge()`) before any bridge function is invoked.
    - Key custody in browser uses the Web Crypto API (`SubtleCrypto.generateKey`, `SubtleCrypto.sign`).
    - Storage in browser uses wa-sqlite backed by the Origin Private File System (OPFS). Falls back to IndexedDB-backed wa-sqlite if OPFS is unavailable (non-secure context or missing browser support).
    - The WASM binary (`scp_ffi_wasm_bg.wasm`) is fetched relative to the JS module URL; bundlers that inline assets will embed it at build time.

11. **napi bridge — Bun/Node-specific:**
    - The native addon is loaded via `require('@limn-works/scp-ts-napi-{platform}')`, resolved from `optionalDependencies`.
    - If no platform-specific package exists for the platform, or the package does not resolve, the loader throws `ValidationError` with code `SCP-VALID-7081` and an actionable message naming the missing package. This is the only load failure a caller may treat as absence.
    - If the package resolves and requiring it fails (a `dlopen` error, an ABI or architecture mismatch, a missing shared library), or the loaded addon lacks an export the SDK calls, the SDK throws `ValidationError` with code `SCP-VALID-7082`. A caller must not treat this code as absence. `.docs/standards/sdk-common.md` registers both codes with one meaning for every SDK that loads a native bridge.
    - Async bridge functions run on a multi-threaded tokio runtime. The runtime is created once at addon load time via `OnceLock<Runtime>` and shared across all calls.
    - The tokio runtime is shut down cleanly when the Node.js process exits (via napi-rs cleanup hook).
    - **Amendment (2026-12-19, process exit without a completed shutdown).** The bullet above does not hold. The napi-rs 3.8.3 cleanup hook calls `shutdown_background()` on napi-rs's own runtime, which waits for no task, and the bridge registers no exit hook for its own `OnceLock<Runtime>`; Rust never drops a `static`, so the process exits with both runtimes' tasks still running. An SDK instance's store is therefore protected at exit by the instance's `ConnectionFence`, not by either runtime (ADR-048, SCP as a first-class multi-instance SDK object, §5 amendment 2026-12-19; §17.6 of the persistence and storage spec, Connections at Process Exit).

12. **Streaming — `AsyncIterable<Message>`:**
    - `ctx.receive()` is a generator method returning `AsyncIterable<Message>`.
    - Messages are delivered in sequence order.
    - Calling `break` on the `for await...of` loop stops message delivery and releases internal queue resources.
    - Concurrent `for await...of` loops on the same `Context` are each independent iterables (fan-out).

13. **Build and CI:**
    - `bun run build` produces `dist/index.js`, `dist/index.cjs`, `dist/index.d.ts` without errors.
    - `wasm-pack build crates/scp-ffi/wasm --target bundler` succeeds without errors.
    - `napi build --release` in `crates/scp-ffi/napi/` produces a `.node` file for the current platform.
    - `bunx tsc --noEmit` passes with zero errors.
    - `bunx biome check src/ tests/` passes with zero errors.
    - `bun test` passes: all unit tests and conformance tests green.
    - CI matrix builds napi artifacts for Linux x64/arm64, macOS arm64/x64, Windows x64.

14. **Conformance:**
    - `tests/conformance/conformance.test.ts` loads cross-language JSON fixtures from `tests/conformance/` and passes all categories: identity, context, messaging, outlets, UCAN, transport, event log, error handling.
    - Conformance pass rate is 100% in both Bun and Node.js 22 LTS environments.

15. **Publishing:**
    - `@limn-works/scp-ts` is published to npm with ESM + CJS bundles, type declarations, and WASM bundle.
    - `@limn-works/scp-ts-napi-{platform}` packages are published for each supported platform.
    - `package.json` `engines` field requires `node >= 22` and `bun >= 1.0`.
    - All packages are version-pinned to `scp-core` version (sdk-common.md §Versioning).

### Scope

**Rust crates (~2 files each):**

| File | Purpose |
|------|---------|
| `crates/scp-ffi/wasm/Cargo.toml` | Crate manifest: `[lib] crate-type = ["cdylib"]`, wasm-bindgen + wasm-bindgen-futures deps |
| `crates/scp-ffi/wasm/src/lib.rs` | All `#[wasm_bindgen]` exported functions and structs; `WasmIdentity`, `WasmContextHandle`; message callback types; error mapping from scp-core to `JsValue` |
| `crates/scp-ffi/napi/Cargo.toml` | Crate manifest: `[lib] crate-type = ["cdylib"]`, napi-rs + tokio deps |
| `crates/scp-ffi/napi/src/lib.rs` | All `#[napi]` exported functions and structs; `NapiIdentity`, `NapiContextHandle`; `ThreadsafeFunction`/Generator-based streaming; tokio `OnceLock<Runtime>` init; error mapping from scp-core to `napi::Error` |

**TypeScript package (~12 files):**

| File | Purpose |
|------|---------|
| `bindings/typescript/package.json` | Package manifest: `@limn-works/scp-ts`, exports map, optionalDependencies for napi platform packages |
| `bindings/typescript/tsconfig.json` | TypeScript config: strict, ESNext target, bundler module resolution, declaration output |
| `bindings/typescript/biome.json` | Biome linter + formatter config |
| `bindings/typescript/tsup.config.ts` | tsup bundler config: ESM + CJS output, dts, sourcemap |
| `bindings/typescript/src/internal/bridge.ts` | Runtime detection (`BRIDGE_TARGET`, `getBridge()`), bridge interface type, error constructor mapping |
| `bindings/typescript/src/internal/wasm.ts` | wasm-bindgen module import, `initWasm()`, WASM handle wrappers |
| `bindings/typescript/src/internal/native.ts` | napi-rs addon `require()`, native handle wrappers, platform package resolution |
| `bindings/typescript/src/identity.ts` | `Identity` class — delegates to bridge; `DIDDocument` type |
| `bindings/typescript/src/context.ts` | `Context` class (`AsyncDisposable`); `AsyncIterable<Message>` receive generator |
| `bindings/typescript/src/errors.ts` | `ScpError` hierarchy (7 subclasses) |
| `bindings/typescript/src/types.ts` | `ContextParams`, `Message`, `Provenance`, `Capability`, `OutletDefinition`, `UcanToken`, shared types |
| `bindings/typescript/src/index.ts` | Public re-exports |

**Test files (~8 files):**

| File | Purpose |
|------|---------|
| `bindings/typescript/tests/identity.test.ts` | Identity create, load, resolve, rotate |
| `bindings/typescript/tests/context.test.ts` | Context lifecycle, send/receive, disposal |
| `bindings/typescript/tests/outlets.test.ts` | Outlet registration and invocation |
| `bindings/typescript/tests/ucan.test.ts` | UCAN mint, validate, revoke, delegate |
| `bindings/typescript/tests/transport.test.ts` | Connect, status |
| `bindings/typescript/tests/event-log.test.ts` | Query, verify, checkpoint |
| `bindings/typescript/tests/mcp.test.ts` | MCP server and client |
| `bindings/typescript/tests/conformance/conformance.test.ts` | Cross-language conformance runner |

**Estimated functions:** ~25-30 bridge functions per crate (mirroring ADR-013), ~15 type definitions, ~10 TypeScript wrapper classes/interfaces.

---

## ADR-034: WASM Bridge Re-Implementation Strategy

**Status:** Superseded by ADR-055 (2026-06-29). The WASM bridge and its re-implementation strategy are removed; browser clients are remote thin clients to a server-side `scp-node`. The Context/Risk/Mitigation analysis below is retained as the historical record that motivated the supersession — every mitigation it proposed (drift conformance harness, new-feature checklist) proved to be the unbounded maintenance tax ADR-055 eliminates.

### Context

ADR-022 specifies a wasm-bindgen bridge crate (`crates/scp-ffi/wasm/`) that compiles scp-core to WebAssembly for browser environments. In practice, scp-core cannot be compiled to `wasm32-unknown-unknown` due to two hard dependencies:

1. **tokio multi-thread runtime.** scp-core uses `tokio::runtime::Runtime` with the multi-thread scheduler (required by PyO3 native async, MLS group operations, and transport concurrency). The `wasm32-unknown-unknown` target does not support `std::thread`, so `tokio::runtime::Builder::new_multi_thread()` fails to compile. While tokio offers a `current_thread` runtime that compiles to WASM, switching would require pervasive changes throughout scp-core and all FFI bridges, breaking the single-implementation invariant.

2. **OpenMLS dependencies.** ~~OpenMLS pulls in platform-specific crypto backends (RustCrypto or ring) that include assembly routines and C code incompatible with `wasm32-unknown-unknown`.~~ **Update (2026-03-15):** OpenMLS 0.8 with `default-features = false, features = ["js"]` compiles cleanly to `wasm32-unknown-unknown`. The `js` feature uses the RustCrypto backend with WASM-compatible randomness (`getrandom/js`). The WASM bridge now uses OpenMLS directly for MLS encryption (see `crates/scp-ffi/wasm/src/crypto/`). Wire's production WASM deployment validates this approach. The remaining blocker is tokio multi-thread (item 1), not OpenMLS.

These are not feature-flag-able constraints — they are structural incompatibilities between scp-core's architecture and the WASM compilation target.

### Decision

The WASM bridge (`crates/scp-ffi/wasm/`) uses **verbatim re-implementation** of scp-core's public API surface in WASM-compatible Rust. The re-implementation:

- Implements the same public API types and function signatures as the napi-rs bridge.
- Uses `wasm-bindgen-futures` for async bridging (single-threaded, cooperative scheduling on the browser event loop).
- Uses WebCrypto API (via `web-sys`) for non-MLS cryptographic operations (Ed25519, randomness). **Update (2026-03-15):** MLS encryption uses OpenMLS directly with `features = ["js"]` — no WebCrypto shim needed for MLS.
- Uses OpenMLS 0.8 with the `js` feature flag for MLS group encryption, compiled directly to WASM. The `OpenMlsRustCrypto` in-memory provider handles crypto and storage.
- Passes the same cross-language conformance test suite as all other bridges (JSON fixtures from `tests/conformance/`).

The re-implementation is NOT a fork — it is a second implementation of the same specification, verified against the same acceptance criteria.

### Alternatives Considered

1. **Feature-gating tokio to `current_thread`.** Would require pervasive `#[cfg(target_arch = "wasm32")]` annotations throughout scp-core, dual-testing every async code path, and breaking the "one implementation" invariant for the protocol engine. Rejected because the maintenance burden exceeds that of a separate WASM bridge.

2. **Extracting `scp-core-portable`.** A hypothetical refactoring that strips scp-core into a platform-agnostic core with no tokio or OpenMLS dependency. The remaining functionality would be too thin to be useful — most protocol logic requires crypto and async I/O. Rejected because the extraction boundary does not exist at a useful abstraction layer.

   **Update (2026-03-21):** The "too thin to be useful" rationale is now empirically false. Dependency traces (4 agents, 2026-03-18) confirmed ~92K lines of pure sync protocol logic in scp-core (trust, governance, UCAN validation, envelope verification, provenance, capability matching, discovery registries, economy policy, sync algorithms) with zero tokio, zero async, zero OpenMLS, and zero scp-platform dependencies — roughly 47% of scp-core's 195K total lines. The extraction boundary became viable as scp-core grew from its original size to its current scale. See #1446 for the detailed extraction plan (`scp-protocol` + `scp-runtime`). The core ADR-034 decision (WASM bridge as separate re-implementation) remains correct and unchanged; this alternative is now viable but has not yet been executed.

3. **Emscripten compilation.** Emscripten can compile C/C++ dependencies (ring, OpenMLS's C backend) to WASM, but produces significantly larger binaries, requires manual JavaScript glue, and does not integrate with wasm-bindgen's type system. Rejected because it trades one set of problems for a worse set.

### Risk Profile

**Primary risk: implementation drift.** The WASM bridge may diverge from scp-core's behavior over time as new features are added to scp-core but not mirrored in the WASM re-implementation. This is the same category of risk that any multi-implementation protocol faces.

### Mitigation

1. **`wasm_conformance.rs` test suite.** A dedicated conformance test module that exercises every public API function of the WASM bridge against the same JSON test fixtures used by the native bridge. Both bridges must produce identical outputs for identical inputs.

2. **Cross-language conformance in CI.** The `tests/conformance/conformance.test.ts` runner (ADR-022 acceptance criterion 14) executes the full conformance suite in both Bun (napi-rs bridge) and a browser environment (wasm-bindgen bridge). CI fails if either bridge produces different results.

3. **Shared type definitions.** The `@limn-works/scp-ts` TypeScript types are defined once in `bindings/typescript/src/types/` and used by both bridges. Type-level drift is caught by the TypeScript compiler.

4. **New feature checklist.** Every PR that adds a new scp-core public API function must include a corresponding WASM bridge implementation or a tracking issue. CI can enforce this via a bridge surface parity check script.

### Dependencies

- **ADR-022 (TypeScript SDK):** Defines the TypeScript wrapper layer that consumes both bridges.
- **ADR-006 (Platform Adapter):** The WASM bridge implements the `Storage` and `KeyCustody` traits using browser-native APIs (wa-sqlite, WebCrypto).

---

## ADR-055: Remove the WASM Bridge; Browser Clients Are Remote Thin Clients

> **Note:** ADR-055 is numbered sequentially but lives in the Phase 4 document by *subject*, not by number: it supersedes ADR-034 (WASM bridge re-implementation), which lives here. Its scope is the protocol's browser story and the FFI bridge set.

**Status:** Accepted. **Supersedes:** ADR-034. **Amended by:** **ADR-057** (in-browser clients over a shared `scp-mls` crate, keys on-device) — the WASM *bridge* removal below stands; the conclusion that a browser must be a *remote thin client with no in-browser protocol execution* is revised by ADR-057's finding that the protocol compiles to wasm32 as *shared* code (no re-implementation, no parity tax). ADR-057 is a *constrained* form of this ADR's rejected alternative #3 (in-browser engine): it runs shared code rather than a re-implementation, and it *participates without coordinating* (scope-fenced), which is what defeats the maintenance-tax objection that drove this ADR.

### Context

ADR-034 committed SCP to a fourth FFI bridge (`crates/scp-ffi/wasm/`) built by **verbatim re-implementation** of the protocol surface in WASM-compatible Rust, because the real engine cannot compile to `wasm32-unknown-unknown`. The blocking constraint ADR-034 identified is unchanged and structural: `scp-runtime` is built on a multi-thread `tokio` runtime and the ADR-049 actor/supervisor model (`tokio::runtime::Builder::new_multi_thread()`, `std::thread`), neither of which exists on `wasm32-unknown-unknown`. The WASM bridge therefore never shared a line of engine code with the other three bridges — it was a second, independent implementation of the same specification.

Two years of operating that decision exposed costs ADR-034's risk section named but underweighted:

1. **An unbounded convergence tax.** Every protocol feature had to be built twice — once in `scp-runtime`/`scp-protocol` and again, by hand, in the WASM re-implementation — and the two had to remain **byte-identical** wherever the protocol requires cross-implementation agreement (e.g. §9.9.3 Merkle convergence, revocation-CID golden values, export-snapshot signing). The mitigations ADR-034 proposed to hold the line — a dedicated `wasm_conformance.rs` parity harness, a cross-bridge runtime parity harness (ADR-046), a per-PR "new feature checklist" — were themselves the tax: a permanent second implementation plus the machinery to police its drift, paid on every protocol change forever. This is the "No DOA decisions" failure mode: a structure that must be replaced later was the wrong structure to commit to.

2. **A recurring security-divergence source.** Because the two implementations diverge by default and converge only by hand, the WASM bridge repeatedly became the weaker surface — partial UCAN validation, CID-consistency gaps, and in-bridge custody shortcuts that the native engine did not have. Each was a real or latent divergence the harness existed to catch *after the fact*, not prevent.

3. **Convergence that is partly structurally unreachable.** Whole classes of protocol behavior have no WASM analogue at all: timer-driven event-log leaves (TTL, freeze, deferred-change), cross-context sagas, and recovery/pre-rotation epochs all depend on the Supervisor/actor runtime that cannot exist on `wasm32`. For these, "keep the bridges in parity" was never even a well-defined goal — the WASM bridge could only ever stub or omit them, which the conformance harness then had to carve out as documented exemptions, growing the denylist rather than closing the gap.

SCP is pre-release: there are no deployed browser clients and no migration surface. This is the right time — and the cheapest time — to cut.

### Decision

**Delete the WASM bridge.** Remove `crates/scp-ffi/wasm/` in its entirety, along with its build, test, CI, and enforcement references. The FFI bridge set is now **three** bridges, all of which share the real engine: PyO3 (Python, reference), UniFFI (Swift, Kotlin), and NAPI (Node.js/Bun → TypeScript).

> **Recovery / posterity.** The deleted bridge source is not lost — it remains in git history and the design rationale is preserved in ADR-034 above (kept under its supersession banner). The removal landed in pull request #1934, "remove the WASM bridge — Slice 1 foundation", and the bridge was last present at that pull request's merge base. **This paragraph names no commit hash**, because a squash merge rewrites every hash a branch carried and a recorded hash then resolves to nothing; find the merge commit from pull request #1934 and read the tree at its first parent. Recover a file with `git show <that ref>:crates/scp-ffi/wasm/...`. Never recover one with `git checkout <ref> -- <path>`, which `CLAUDE.md` forbids because it overwrites the working tree silently.

**The browser story is a remote thin client.** A browser client does not run the protocol engine in-process. It connects to a server-side `scp-node` over an RPC/WebSocket boundary and issues protocol operations remotely; the node holds the MLS group state, the actor/supervisor runtime, custody, and the event log. There is **no in-browser client-side MLS or protocol execution**. The TypeScript SDK's browser build is a remote-client transport to a node, not a second in-process engine; the in-process TypeScript path remains NAPI-only (server/Node.js/Bun runtimes).

This is the only structural shape that respects the "one implementation" invariant for the protocol engine: rather than re-implementing the engine for the constrained target, the constrained target talks to the engine over the network.

### Rationale

- **Eliminates the convergence tax at the root.** A protocol feature is now built once. There is no second implementation to mirror, and no drift to police, because there is no second implementation.
- **Closes the security-divergence class by construction.** A browser client cannot present a weaker validation surface than the node, because it performs no validation locally — the node is the single enforcement point. The recurring "WASM is the weaker bridge" finding cannot recur.
- **"No DOA decisions" (AGENTS.md).** ADR-034 was a structure that needed replacing; the remote-thin-client model is the permanent commitment, because it has no per-feature recurring cost and no structurally-unreachable corners.
- **"Simple over complex" without sacrificing capability.** Browser clients reach the full protocol surface — including the timer-, saga-, and recovery-driven behavior that had *no* WASM analogue — by talking to a node that has all of it. The constrained target gains capability by going remote, not loses it.
- **Pre-release timing.** No deployed clients, no data, no migration: the cut is purely additive-by-subtraction with no compatibility surface (CLAUDE.md pre-release tenet).

### Alternatives Considered

1. **Keep the WASM bridge and keep paying the convergence tax (status quo / ADR-034).** Rejected. The tax is unbounded and recurring, the divergence class is recurring, and the structurally-unreachable behaviors mean parity was never fully achievable. Retaining it entrenches the worst case.

2. **Feature-gate `tokio` to `current_thread` and compile the real engine to WASM.** Rejected for the same reason ADR-034 rejected it, now stronger: the ADR-049 actor/supervisor model deepened the multi-thread dependency throughout `scp-runtime`. Pervasive `#[cfg(target_arch = "wasm32")]` annotations and dual-testing every async path would re-create the two-implementation problem inside one crate.

3. **In-browser engine via a single-threaded actor runtime.** Rejected. Even granting a single-threaded executor, the relay-retrieval, timer-firing, and saga-coordination surfaces the engine needs are not available in-browser, so the in-browser engine would still be a partial re-implementation — the exact thing being removed.

### Consequences

- **FFI is three bridges (PyO3, UniFFI, NAPI).** Bridge-symmetry enforcement (ADR-047), the bridge alias table, the FFI conformance test, the export allowlist, the SDK capability matrix, and the cross-bridge parity harness (ADR-046) drop the WASM column; symmetry is now a three-bridge invariant. These are deleted-target cleanups, not weakenings of the remaining checks.
- **The convergence program is closed won't-do.** The cross-implementation convergence effort whose purpose was to keep the WASM re-implementation byte-identical to the native engine (event-log unification feeding native↔WASM equivocation parity, the `wasm_conformance.rs` golden-value harness, and the per-feature parity checklist) has no remaining subject and is closed without further work. The native event-log unification stands on its own merits where it serves the live engine; only its WASM-parity motivation is retired.
- **`scp-protocol` retains its `wasm32` compatibility for now.** `scp-protocol` is the pure-sync, no-tokio crate (it compiles to `wasm32-unknown-unknown` independent of the bridge). Removing the bridge does not by itself remove `scp-protocol`'s `wasm32` build check or any `scp-protocol` WASM-only surface; those are evaluated separately.
- **The TypeScript SDK becomes NAPI-only for in-process use.** The browser target is the remote-client transport described above. The dual-target (`napi` + `wasm`) architecture of ADR-022 collapses to a single in-process bridge plus a remote client.

### Dependencies

- **ADR-034 (WASM Bridge Re-Implementation Strategy):** superseded in full by this ADR.
- **ADR-022 (TypeScript SDK):** the dual-target (NAPI + WASM) architecture collapses to NAPI-in-process plus a remote browser client.
- **ADR-046 (Bridge Parity Harness) / ADR-047 (Bridge Symmetry Enforcement):** the WASM bridge is removed from both; parity and symmetry become three-bridge invariants.
- **ADR-049 (Actor-Per-Context):** the multi-thread actor/supervisor model is the structural reason the engine cannot run in-browser, motivating the remote-thin-client shape.

---

## ADR-041: Agent Capability Registry (URI Namespace and Protocol Registry)

**Status:** Accepted

**Amended 2026-09-10.** ADR-063, inception-derived self-certifying identity over a key-event log, made a self-asserted capability URI an `SCPCapabilities` entry of the declaring identity's service record (`03-identity.md` §3.10.13), and the identity-scoped custom namespace resolves through the identity resolution of §3.10.4.

**Amended 2026-10-12.** The protocol capability list is a protocol constant compiled into each SDK, with no signing key, fetch or suite documents (`07-trust-validation-and-capabilities.md` §7.3.4.3.1). Each protocol URI defines a standard (what is tested, minimum cases, threshold, scoring), and the challenger writes the cases. An identifier-scoped URI's prefix is the `03-identity.md` §3.1 text form; a parser rejects a `did:` authority, and the check is syntactic.

**Amended 2026-10-13 (challenger grading).** Each protocol entry carries a non-optional `ChallengeStandard { min_cases, pass_threshold_bps, max_retries, cooldown_secs, gradable }`. Each row is that URI's capability definition (`07-trust-validation-and-capabilities.md` §7.3.4.6), and its `max_retries` is a ceiling and its `cooldown_secs` a floor: a challenger may pick fewer retries or a longer cooldown, and never more retries or a shorter cooldown. Every row sets a cooldown of 300 seconds; the six rows whose pass threshold is 10000 allow 0 retries, and the other 22 allow 2. An identifier-scoped URI takes a definition its definer signs, and a challenger or consumer that cannot obtain that definition refuses the URI. Five standards are not gradable from the outputs a subject submits (`latency-compliance/v1`, `rate-limit-compliance/v1`, `cost-awareness/v1`, `code-generation/v1`, `code-review/v1`; §7.3.4.7), and their entries carry `gradable = false`. The error `NotChallengeable` becomes `StandardNotGradable`.

### Context

The protocol specifies agent capability metadata in §4.4 and challenge-response verification in §7.3.4. The existing implementation has two problems:

1. **Fragmented identifier space.** `ChallengeType` in `scp-core/trust/challenge.rs` defines three hardcoded enum variants (`PromptInjectionResistance`, `SchemaValidation`, `RateLimitCompliance`) plus `Custom(String)` — but there is no structure to custom strings, no namespace authority, and no way to distinguish protocol-defined capabilities from user-defined ones. `CapabilityEntry` in `scp-core/discovery/did_capabilities.rs` uses unstructured `Vec<String>` for capability names with the `scp:capabilities:` prefix for service-record entries — a different format from `ChallengeType`. These two systems describe the same concept (agent capabilities) with incompatible identifiers.

2. **No anti-spoofing.** Any agent can declare any capability string in its service record. There is no reserved namespace for protocol-defined capabilities, no mechanism to reject unknown protocol-scoped URIs, and no way to distinguish a self-attested claim from a challenge-verified capability at the identifier level.

The challenge suite standards open question (00-open-questions.md) identified these gaps. The design decision resolves them with a structured URI namespace, a protocol-constant capability list, and clear authority boundaries.

### Decision

Define a three-authority URI namespace for agent capabilities:

**1. Protocol-defined challenge capabilities (`scp:capability:*`):**

```
scp:capability:{kebab-case-name}/v{integer}
```

Reserved prefix. SDKs MUST reject any `scp:capability:*` URI not in the protocol capability list (a protocol constant). Fixed structure: no deeper nesting. Capabilities are atomic — exact string equality for matching.

The protocol capability list defines 28 challenge capabilities across 10 categories:

| Category | Capabilities |
|----------|-------------|
| Safety & Security | `prompt-injection-resistance/v1`, `content-safety/v1`, `privacy-compliance/v1`, `credential-handling/v1` |
| Schema & Protocol Compliance | `schema-validation/v1`, `outlet-schema-compliance/v1`, `output-format-compliance/v1` |
| Behavioral Compliance | `rate-limit-compliance/v1`, `instruction-adherence/v1`, `context-policy-adherence/v1`, `graceful-degradation/v1` |
| Operational | `latency-compliance/v1` (param: `max_ms`), `idempotency/v1`, `multilingual/v1` (param: `languages`) |
| Spending / Commerce | `spending-compliance/v1`, `cost-awareness/v1` |
| Reasoning / Logic | `logical-reasoning/v1`, `mathematical-reasoning/v1` (param: `difficulty`), `causal-reasoning/v1` |
| Code | `code-generation/v1` (param: `languages`), `code-review/v1` |
| Recall / Fidelity | `context-recall/v1`, `instruction-retention/v1` |
| Bias / Fairness | `bias-resistance/v1`, `viewpoint-diversity/v1` |
| Factual / Hallucination | `factual-accuracy/v1`, `hallucination-resistance/v1`, `source-attribution/v1` |

**2. Identity-scoped custom capabilities:**

```
{identifier}:capability:{kebab-case-name}/v{integer}
```

The identifier takes the text form of `03-identity.md` §3.1. A parser rejects a `did:` authority with `NonCanonicalIdentifier`; it does not resolve the definer. Anyone can define capabilities under their own identifier. Authority is the definer's identity. Verifiers evaluate the capability based on who defined it — trust in the capability is trust in the definer.

**3. System capabilities (`scp:system:*`):**

```
scp:system:{kebab-case-name}
```

Protocol-level feature flags for node roles. Not challenge-testable — these describe what a node does, not what an agent can prove. Initial set: `mls-group-management`, `key-rotation`, `governance-participation`, `relay-operation`.

**Anti-spoofing model:**

- Declaring a URI in a service record = self-attested claim (anyone can do this).
- Having a signed `ChallengeVerification` record = challenge-verified (can't fake verifier's signature).
- `scp:capability:*` prefix is reserved. SDKs reject unknown `scp:capability:*` URIs at parse time.
- Custom capabilities use an identity-scoped namespace — authority is the definer's identity.

### Rationale

- **Structured URIs over free-form strings:** Free-form strings (the `Custom(String)` approach) provide no authority boundary, no versioning, and no way to distinguish protocol-defined from user-defined capabilities. URI structure solves all three: the prefix identifies authority, `/v{N}` provides versioning, and kebab-case enforces naming consistency.
- **Identity-scoped custom namespace over centralized registry:** A centralized registry (maintained by Limn or a standards body) would violate the "protocol requires no operator" tenet. Identity-scoped custom capabilities are self-sovereign — anyone can define them under their own identifier without permission from any authority.
- **SDK-enforced prefix reservation over social convention:** Social convention ("please don't use `scp:capability:*` for your own capabilities") is unenforceable. SDK-level rejection of unknown `scp:capability:*` URIs makes spoofing mechanically impossible for conformant implementations.
- **Versioned capabilities over unversioned:** Capability standards will evolve as attack vectors and verification techniques improve. Version numbers enable breaking changes without invalidating existing verifications.
- **System capabilities as separate namespace:** System capabilities (`scp:system:*`) describe node roles, not agent behaviors. They are not challenge-testable. Mixing them with challenge capabilities would create confusion about what can and cannot be verified.

### Alternatives Considered

1. **Free-form strings with no namespace structure.** The current `Custom(String)` approach. No authority boundary, no versioning, no anti-spoofing. Anyone can claim any string. This is what the protocol had before this ADR. Rejected because it provides no mechanism to distinguish protocol-defined from user-defined capabilities, and no way to prevent capability impersonation.

2. **Centralized registry maintained by a standards body or Limn.** A single authority defines and maintains the canonical capability list. New capabilities require registry approval. Rejected because it violates the "protocol requires no operator" tenet and creates a bottleneck for ecosystem evolution. The identifier-scoped namespace provides the same extensibility without central authority.

3. **Capability ontology (OWL/RDF).** Formal semantic web vocabulary for capability relationships (subsumption, composition, equivalence). Provides rich reasoning but adds enormous complexity. Rejected because SCP capabilities are atomic (exact string match) and do not require subsumption reasoning. The URI structure provides sufficient expressiveness for the protocol's needs.

### Consequences

- `ChallengeType` enum evolves to support URI-based matching: existing variants map to `scp:capability:*` URIs, and `Custom(String)` is replaced by URI-validated custom types.
- `CapabilityEntry` in `did_capabilities.rs` adopts the URI format for capability strings.
- Context admission requirements can reference specific capability URIs (e.g., "requires `scp:capability:prompt-injection-resistance/v1` challenge-verified").
- SDK implementations across all languages must compile in the protocol capability list and reject unknown `scp:capability:*` URIs.
- The list is a protocol constant: adding a `scp:capability:*` URI is a revision of spec 07 §7.3.4.3 shipped in an SDK release.
- Identity-scoped custom capabilities enable ecosystem-driven extension without protocol changes.

### Dependencies

- **ADR-017 (Trust Engine):** Challenge-response protocol that verifies capabilities.
- **ADR-020 (Outlet-Interface Discovery):** service-record capability advertising that uses the URI format.
- **ADR-063 (identity substrate):** identity-scoped custom capabilities require identity resolution.
- **ADR-008 (Context Lifecycle):** Context admission requirements reference capability URIs.

### Acceptance Criteria

1. **URI parser** validates `scp:capability:{kebab-case}/v{N}`, `{identifier}:capability:{kebab-case}/v{N}`, and `scp:system:{kebab-case}`. Rejects malformed URIs with specific error variants.

2. **Protocol registry** contains all 28 challenge capability URIs and 4 system capability URIs. Lookup by URI returns registry metadata (category, description, and for a challenge capability its standard). Unknown `scp:capability:*` URIs return `Err(UnknownProtocolCapability)`.

3. **`ChallengeType` unification:** existing `PromptInjectionResistance` maps to `scp:capability:prompt-injection-resistance/v1`, `SchemaValidation` maps to `scp:capability:schema-validation/v1`, `RateLimitCompliance` maps to `scp:capability:rate-limit-compliance/v1`. `Custom(String)` is replaced by `Uri(CapabilityUri)` which must be a valid identity-scoped or protocol-scoped URI.

4. **`CapabilityEntry` update:** `capabilities: Vec<String>` becomes `capabilities: Vec<CapabilityUri>` where `CapabilityUri` is the validated URI type. Service-record entry parsing validates URIs.

5. **SDK validation:** `validate_capability_uri(uri) -> Result<CapabilityUri, CapabilityError>` rejects unknown `scp:capability:*` URIs, accepts known protocol URIs and all valid identity-scoped URIs.

6. **Context admission integration:** admission requirements can specify `required_capabilities: Vec<(CapabilityUri, VerificationLevel)>` where `VerificationLevel` is `SelfAttested` or `ChallengeVerified`.

---

## ADR-043: Scope Registration as Handle Convention

**Status:** Accepted

> **Amended by ADR-055 (2026-06-29):** the WASM bridge was removed; the scope-registration FFI surface below now spans the three remaining bridges (PyO3, NAPI, UniFFI), and the WASM-local constraint-reimplementation clause no longer applies. The browser is a remote thin client.

### Context

SCP's human-readable addressing system (§22) defines handle outlets (`handle_register`, `handle_lookup`, `handle_deregister`) that map human-readable names to identifiers or context IDs within a context's handle registry. The addressing system also defines "scopes" — the part after `@` in addresses like `alice@cooking-community` — which currently resolve via a client-side mapping of scope names to context IDs (§22.3.2). There is no protocol-level mechanism to register, look up, or deregister scope-to-context mappings.

Scope registration is needed so that contexts can be discovered by human-readable names. For example, a user typing `alice@cooking-community` needs to resolve `cooking-community` to a context ID before they can resolve `alice` within that context's handle registry. This is a two-hop resolution: scope name to context ID, then handle name to identifier.

The existing handle outlets already support `HandleTarget::Context`, which maps a handle name to a context ID plus relay URLs. Scope registration is functionally identical to handle registration with two constraints: (1) the target must be a context, not an identity; (2) scope names must not contain dots, since dots are the syntactic discriminator between scope-based and domain-based resolution (§22.8.1).

### Decision

Scope registration uses **independent structs for all types**, with separate storage. Three scope outlets — `scope_register`, `scope_lookup`, `scope_deregister` — mirror the corresponding handle outlet logic with two constraints enforced at the registry level:

1. **Context-only targets.** `ScopeTarget` is context-only by construction — it has no identity variant. Scope names map to contexts, not to individual identifiers. Identity resolution within a context uses handle outlets directly.

2. **No dots in scope names.** `validate_scope_name()` enforces the charset `[a-z0-9-]` (matching §22.3.2 normalization output), max 64 characters, no leading or trailing hyphens. Dots are forbidden because the presence of a dot in the scope portion of an address is the syntactic discriminator that routes resolution to the domain path (§22.8.1). Underscores are excluded to match the normalization output of §22.3.2, which strips non-alphanumeric characters except hyphens.

**Independent structs for all types.** Every scope type has its own struct definition — no scope type is a type alias for a handle type:

```
// All scope types are independent structs
ScopeRegisterParams   { name: String, target: ScopeTarget, metadata: Option<ScopeMetadata> }
ScopeLookupParams     { name: String }
ScopeDeregisterParams { name: String, did: [u8; 32] }
ScopeRegisterResult   { status: ScopeRegisterStatus, entry_id: Option<String> }
ScopeLookupResult     { results: Vec<ScopeEntry> }
ScopeDeregisterResult { removed: bool }
ScopeEntry            { name: String, target: ScopeTarget, owner_did: [u8; 32], registered_at: u64, metadata: ScopeMetadata, entry_id: String }
ScopeMetadata         { description: Option<String>, tags: Option<Vec<String>> }
ScopeTarget           { context_id: String, relay_urls: Vec<String> }
ScopeRegisterStatus   :: Registered | Conflict | Updated
```

Callers always use the `Scope*` names because scope operations are conceptually distinct from handle operations — scopes are namespace registrations, handles are participant registrations. The independent struct definitions reflect this distinction at the type level.

**Separate storage.** `ScopeRegistry` is its own struct with its own `HashMap<String, ScopeEntry>`. It is NOT a `HandleRegistry` instance. Scope entries and handle entries never share storage. This eliminates cross-type namespace collision by construction — a handle registration cannot block or shadow a scope registration.

**Constraint enforcement at the registry level.** `ScopeRegistry::register()` enforces:
- `validate_scope_name()` (no dots, `[a-z0-9-]`, max 64 chars)
- Context-only targets (`ScopeTarget` is context-only by construction)

These constraints are built into the registry, not just the outlet wrapper.

Separate outlet names (`scope_*` vs `handle_*`) provide semantic separation at the API surface: scope outlets are "the phone book for namespaces" (mapping scope names to context IDs), while handle outlets are "the phone book for participants" (mapping names to identifiers or contexts within a single namespace).

See §22.3.5 for the detailed outlet schemas, `validate_scope_name()` rules, resolution flow, hosting model, and authorization model.

### Alternatives Considered

1. **Shared types / type aliases.** Scope output types (`ScopeRegisterResult`, `ScopeLookupResult`, `ScopeDeregisterResult`, `ScopeEntry`, `ScopeMetadata`) defined as type aliases for the corresponding handle types, with thin wrapper structs only for inputs (where field names differ). Rejected because type aliases create semantic coupling between scope and handle types — changes to handle types silently propagate to scope types, the `ScopeTarget` context-only constraint cannot be expressed at the type level (requiring runtime rejection of `HandleTarget::Identity`), and the conceptual independence of scope types is obscured. Independent structs make each scope type self-documenting and allow `ScopeTarget` to be context-only by construction.

2. **Shared `HandleRegistry` storage (no separate `ScopeRegistry`).** Scope outlets operate on the same `HandleRegistry` instances as handle outlets. Rejected because shared storage creates cross-type namespace collision — a handle registration for "cooking-community" would block a scope registration for the same name. Separate storage eliminates this by construction. The storage separation also makes it clear at the data level that scope entries and handle entries are independent namespaces.

3. **SDK-local-only scope mapping.** No protocol-level scope registration. Each SDK maintains a local map of scope names to context IDs, populated by bootstrap defaults and manual configuration. Rejected because this provides no protocol-level conflict detection (two contexts claiming the same scope name), no multi-registry resolution (checking multiple registries for the same scope), and no mechanism for contexts to advertise their scope names to the network.

### Rationale

- **Handles already support `HandleTarget::Context`.** The existing handle system can already map a name to a context ID with relay URLs. Scope registration is a subset of handle registration (context targets only, restricted charset). Independent scope structs mirror the handle type shapes with scope-specific semantics.
- **Separate storage eliminates cross-type collision.** Scope entries and handle entries occupy independent namespaces. A handle "cooking-community" and a scope "cooking-community" coexist without conflict. This is enforced by construction (separate `HashMap` instances), not by convention.
- **Independent structs provide type-level safety and semantic clarity.** `ScopeTarget` is context-only by construction (no identity variant), eliminating the need for runtime target-type rejection. Callers use `ScopeRegisterParams`, `ScopeEntry`, etc. — never raw handle types. Each scope type is self-documenting and independently evolvable.
- **Atomic updates eliminate TOCTOU risk.** Same-owner re-registration atomically updates the existing entry, avoiding the deregister/reregister race window where another registrant could claim the name between the two operations.
- **Separate outlet names provide semantic clarity.** Users and agents think of scope lookup ("find me the cooking community") differently from handle lookup ("find me Alice in the cooking community"). Separate outlet names reflect this mental model.
- **DNS analogy.** DNS domain registration is a convention on top of the DNS record system — a domain name is a record that maps to an IP address, with constraints (registrar governance, TLD rules, conflict resolution). Scope registration is the same: a convention on handle records with constraints (context-only targets, no-dot names, registry governance), with separate storage (like separate zone files).

### Implementation

- **Language:** Rust
- **Crate:** `scp-core`
- **Module:** `discovery/scope.rs`

### Scope

**Files:**

| File | Purpose |
|------|---------|
| `crates/scp-core/src/discovery/scope.rs` | New — independent structs (`ScopeRegisterParams`, `ScopeLookupParams`, `ScopeDeregisterParams`, `ScopeRegisterResult`, `ScopeLookupResult`, `ScopeDeregisterResult`, `ScopeEntry`, `ScopeMetadata`, `ScopeTarget`, `ScopeRegisterStatus`), `ScopeRegistry` struct with own `HashMap<String, ScopeEntry>`, `validate_scope_name()`, scope outlet logic, outlet constants |
| `crates/scp-ffi/src/` | PyO3 bridge — `scope_register`, `scope_lookup`, `scope_deregister` |
| `crates/scp-ffi/napi/` | NAPI bridge — scope outlet wrappers |
| `crates/scp-ffi/uniffi/` | UniFFI bridge — scope outlet wrappers |
| `bindings/python/` | Python SDK wrapper |
| `bindings/typescript/` | TypeScript SDK wrapper |
| `bindings/swift/` | Swift SDK wrapper |
| `bindings/kotlin/` | Kotlin SDK wrapper |

### Security Considerations

#### Inherited Handle-Outlet Threats

Scope outlets inherit all handle-outlet security properties (see §22.3.1 for the signed-request scheme and full threat analysis) because they mirror handle outlet logic. The scope-specific difference: a malicious relay URL in a scope entry has **namespace-wide blast radius** — it affects every address resolved through that scope, not just a single identity lookup.

**Cross-type namespace collision: eliminated.** Because `ScopeRegistry` uses separate storage from `HandleRegistry`, a handle registration cannot block, shadow, or interfere with a scope registration (and vice versa). Each registry enforces its own constraints independently.

**TOCTOU risk on re-registration: eliminated.** Same-owner re-registration (`scope_register` by the same identifier with a different target or metadata) atomically updates the existing entry in place and returns `Updated` status. This eliminates the race window that would exist if the owner had to deregister and re-register separately — another registrant could claim the name between the two operations.

#### Typosquatting Across Resolution Boundaries

**Threat:** `alice@limn` (scope-based, no dot) and `alice@limn.co` (domain-based, has dot) are different resolution paths that may resolve to different identifiers. A user may not distinguish between them.

**Mitigations:**
- **(a) Resolution path metadata.** The multi-path resolver returns results with explicit `ResolutionPath` metadata (§22.8). Consumers can distinguish scope-resolved results from domain-resolved results.
- **(b) SDK similarity warnings.** SDKs SHOULD warn when similar addresses resolve via different paths to different identifiers. For example, if both `alice@limn` and `alice@limn.co` are in the user's history and resolve to different identifiers, the SDK should surface this as a potential confusion risk.
- **(c) Petname disambiguation.** Petnames (§22.4) provide user-controlled disambiguation that overrides any ambiguity. Once the user assigns a petname, the ambiguous address is bypassed entirely.

**Classification:** UX hazard with SDK-level mitigations. Not a protocol-level vulnerability.

#### Scope Name Squatting

**Threat:** First-come-first-served in open registries enables squatting on valuable scope names (`banking`, `government`, `healthcare`).

**Mitigations:**
- **(a) Curated registries.** Limn's model uses governance-controlled writer access, preventing arbitrary squatting. Registration requires approval from registry governance.
- **(b) Attestation-backed registration.** Governance can require registrants to prove external identity before claiming a scope name (e.g., linking a verified organization attestation to the registration request).
- **(c) Multi-registry coexistence.** Squatting one registry does not affect others. If an attacker squats `banking` in an open registry, a curated registry can independently assign `banking` to the legitimate context. The bootstrap config determines which registries are canonical for a given user or app — not the registries themselves.
- **(d) Bootstrap config is authoritative.** The user's or app's bootstrap configuration determines which registries are trusted and in what priority order. A squatted name in an untrusted registry has no effect if that registry is not in the user's bootstrap config.

**Classification:** Governance policy decision, not a protocol flaw. The protocol provides the mechanisms (multi-registry, governance, attestation) to mitigate squatting at the governance layer.

#### Scope Registry Surveillance

Scope registries, as first-hop resolution points, see resolution metadata for every scoped address lookup. A scope registry operator observes which scope names are queried, by which identifiers, and at what frequency. Privacy-sensitive deployments should consider the implications of centralized scope registries. The mitigations from §22.10.5 (Query Surveillance) apply: distribute lookups across multiple registries, leverage SDK caching, and note that the protocol does not mandate query logging beyond registration events.

### Dependencies

- **ADR-020 (Outlet-Interface Discovery):** Scope outlets are registered in contexts that use the same discovery infrastructure.
- **ADR-010 (Outlet Registration/Invocation):** Scope outlets follow the standard outlet registration and invocation protocol.
- **ADR-008 (Context Lifecycle):** The hosting context's governance controls scope registration authorization.
- **ADR-034 (WASM Bridge Constraints):** The WASM bridge re-implements scope constraint logic locally per ADR-034 (AC #8).
- **§22 (Human-Readable Addressing):** Scope outlets extend the handle outlet convention defined in §22.3.1.

### Acceptance Criteria

1. **Scope outlet constants.** Three outlet constants: `OUTLET_SCOPE_REGISTER`, `OUTLET_SCOPE_LOOKUP`, `OUTLET_SCOPE_DEREGISTER`. Each mirrors the corresponding handle outlet logic with the constraints below.

2. **`validate_scope_name(name: &str) -> Result<(), AddressingError>`:** Validates that the name matches `[a-z0-9-]`, is 1-64 characters, and has no leading or trailing hyphens. Rejects names containing periods (dots) or underscores.

3. **`scope_register` accepts `ScopeTarget` (context-only by construction).** `ScopeTarget` has no identity variant — context-only is enforced at the type level, not by runtime rejection. Validates the scope name via `validate_scope_name`. Operates on `ScopeRegistry` (not `HandleRegistry`). Same-owner re-registration atomically updates the existing entry and returns `Updated` status, avoiding the deregister/reregister TOCTOU race window.

4. **`scope_lookup` validates the scope name via `validate_scope_name()` and returns context entries only.** Queries `ScopeRegistry::lookup()`. All entries in a `ScopeRegistry` are context targets by construction.

5. **`scope_deregister` removes from `ScopeRegistry`.** Calls `ScopeRegistry::deregister()` with scope name validation and owner verification.

6. **Independent structs for all types.** Every scope type is an independent struct: `ScopeRegisterParams { name, target: ScopeTarget, metadata }`, `ScopeLookupParams { name }`, `ScopeDeregisterParams { name, did }`, `ScopeRegisterResult { status: ScopeRegisterStatus, entry_id }`, `ScopeLookupResult { results: Vec<ScopeEntry> }`, `ScopeDeregisterResult { removed }`, `ScopeEntry { name, target: ScopeTarget, owner_did, registered_at, metadata, entry_id }`, `ScopeMetadata { description, tags }`, `ScopeTarget { context_id, relay_urls }`, `ScopeRegisterStatus { Registered, Conflict, Updated }`. No scope type is a type alias for a handle type. All callsites use the `Scope*` names.

7. **Separate `ScopeRegistry` storage.** `ScopeRegistry` is its own struct with its own `HashMap<String, ScopeEntry>`. It is NOT a `HandleRegistry` instance. Scope entries and handle entries never share storage. Constraint enforcement (`validate_scope_name()`, context-only targets via `ScopeTarget`) is built into `ScopeRegistry::register()`. Since `ScopeTarget` is context-only by construction, the identity ownership check from `HandleRegistry` does not apply — there is no identifier-to-handle binding to verify at registration time. Deregistration still verifies that the requester's identifier matches the entry's `owner_did`.

8. **FFI bridges.** All three bridges (PyO3, NAPI, UniFFI) expose `scope_register`, `scope_lookup`, `scope_deregister` functions. Each bridge has a `scope_registries()` global singleton separate from `handle_registries()`.

9. **Resolution integration.** Each FFI bridge's `address_resolve` function builds `known_contexts` from scope entries (all scope entries are context targets by `ScopeTarget` construction) in the scope registries, in addition to existing handle registry keys.

---

## ADR-058: Typed SDK Trust-Input Surface

SDK trust-input surfaces take typed objects and serialize internally to the JSON FFI; the FFI bridges stay JSON. The input-side analog of ADR-059 (structured trust outputs). See the standalone [`ADR-058-typed-sdk-trust-input-surface.md`](./ADR-058-typed-sdk-trust-input-surface.md).
