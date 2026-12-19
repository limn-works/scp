# ADR-071: A Running Context Is Its Context's Authority

**Status:** Accepted 2026-12-19. Alec ruled how a context runs on 2026-10-25 and 2026-11-18, chose on 2026-12-18 that a running context founds its MLS group and holds its own leaf, and confirmed on 2026-12-19 that a Remove needs no accompanying revocation. `05-contexts.md` §5.16, Running Context, Operators, and Member Clients, states every rule this record decides.

**Supersedes:** ADR-069, Node-Ordered Commits, and ADR-051, Causal-DAG Application-Event Ordering. Each flips to `Superseded by ADR-071`.

**Amends:** ADR-011, the verifiable event log, in its amendment's exclusion taxonomy and consequence emission; ADR-049, actor-per-context concurrency, in where its actor runs; ADR-063, inception-derived identity over a key-event log, in its 2026-11-02 amendment's context binding; ADR-065, node public-record storage, in a node's ordering role; ADR-066, governance leaves ride the MLS Commit, decisions 2, 5, 10, 27 and 40; ADR-031, multi-admin governance, in who executes and re-checks an action; ADR-029, offline and sync, wherever a member recovered from relays, merged its own Commit before ordering, or ran a context actor (§1 to §6, the rationale, Implementation, Dependencies, acceptance criteria 3 to 5 and the addendum); ADR-001 criterion 6; ADR-050, signed context export; ADR-057, in-browser clients over a shared MLS crate; ADR-030, event-log pruning and checkpointing, in where its economic policy comes from; ADR-038, content access key layer, in who generates an access key; ADR-048, the multi-instance SDK object, in what context state an instance holds and in its context id; ADR-052, the unified construction pattern, in Decision 6's context-creation receiver; ADR-056, canonical context identity, in a context id's form and derivation; ADR-061, outlet invocation modes, in its caller principal and saga open; ADR-053, node is infrastructure, in what a node is and what a participant runs; ADR-008, the context lifecycle, in where its state machine runs; ADR-018, TTL and memory scope, in deletion at close and who executes TTL close; the commit 11.5 saga record (`DEFERRED-commit-11-saga-use-cases.md`), in its FFI saga surface; ADR-012, multi-transport routing, in relay sets for a context's traffic; and ADR-025 and ADR-027, the Apple and Android platform adapters, in the wake's relay-set pull. Each amended record carries a dated amendment that names this record.

**Spec:** `05-contexts.md` §5.16 (§5.16.1 to §5.16.7), §5.15.1 and §5.15.8; `06-cross-context-communication.md` §6.2.0 and §6.2.4; `07-trust-validation-and-capabilities.md` §7.3.1.1 ("Competing Commits", "Commit order") and §7.3.7 ("Where consequences run"); `09-security-model.md` §9.7.1, §9.8.3 and §9.9; `10-infrastructure-and-self-hosting.md` §10.17; `23-sync-and-offline-strategy.md` §23.3 and §23.4.1; the 2026-12-19 entries of `00-open-questions.md`.

## Context

Two records placed a context's authority where no party could hold it.

- **ADR-049** gave each live context one actor task that owns its state. Every SDK instance that created or joined a context ran that actor, so every member's device held a full copy of its context's state and merged its own Commits.
- **ADR-069** made a context's node its MLS Delivery Service. A node appended every submission to one chain and signed each entry under a per-context `context_key`, while holding no MLS group secret. A node could therefore not tell a valid Commit from an invalid one, so members took "the first valid Commit per epoch" from a chain that could carry invalid ones, and no party executed governance except a member.
- **ADR-051** ordered application messages by a causal DAG of member references, because no party held one order of messages.

Alec settled how a context runs, in words `~/.claude/plans/context-operation-plan.md` §1 records verbatim:

- "Nodes are pieces of infrastructure that operate many things. One of those things could absolutely be a specific context. It's just that the node isn't participating in that context as a first-class entity; it's the place where the context runs. The context itself has no awareness of the node." (2026-10-25)
- "contexts. run. in. nodes. nodes. run. on. computers. it may run on a laptop, which is a computer. if the laptop turns off the context is inaccessible." (2026-11-18)
- "The context is the engine for finalization." (2026-10-25) "The CONTEXT processes context specific / private data" (2026-11-03).
- "nodes don't get identities and don't act" (2026-08-17).
- "if a context runs on a single node and that node is off then the context is unreachable. Se la vie." (2026-10-25)
- "If you're in a context, then you're trusting the operator or operators of that context. Don't trust them? don't join it, and start your own." (2026-10-25)
- "the whole point of context driven commit ordering and processing is to STOP starvation." (2026-11-02; in the same exchange Alec named nodes as the party that orders, and the plan records that a running context does it.)

On 2026-12-18 Alec chose the option "Context founds group": a running context creates its MLS group and holds its own leaf. On 2026-12-19 he answered "ok confirmed" to "a Remove needs no accompanying revocation".

## Options considered

1. **A node orders and signs, and holds no group secret (ADR-069).** Lost: a party that cannot decrypt a Commit cannot refuse an invalid one, cannot execute governance, and cannot process a context's private data, which "The context is the engine for finalization" and "The CONTEXT processes context specific / private data" require. It also gave a node a key and a signature, against "nodes don't get identities and don't act".
2. **Each member's SDK runs its own copy of a context (ADR-049 as deployed) and orders messages by causal DAG (ADR-051).** Lost: no copy is authoritative, so two members that commit at one epoch split their group unless every member runs fork-merge machinery (ADR-067, superseded), and a phone runs a context, which Alec ruled out: "Phone only context should never have been a thing."
3. **Members hand a running context each epoch's secrets.** A running context would sit outside its MLS tree and receive each epoch's secrets from each committer. Lost: a party outside a tree can only propose, never commit (RFC 9420 §12.1.8), so governance execution and TTL close would wait for a member, and a running context's hold on its own secrets would rest on every committer.
4. **A running context founds its group with a leaf of its own, runs in a node under its operators, and members are its clients.** Chosen. It is the only option in which one party holds a context's secrets, decides its order, and executes its governance, while a node holds nothing of it.

## Decision

1. **Where a context runs.** A context runs in a node, and a node runs on a computer, never on a phone. Each context has exactly one running instance, its running context, and a node hosts any number of them (`05-contexts.md` §5.16.1). An SDK on a computer may start a node that hosts contexts; its member side reaches each hosted context over a context link, as a remote member does.
2. **A node holds nothing of a context.** A node gives each running context storage, a network route and its host computer's key custody. It holds no key of a context, signs nothing for a context, and orders, admits, refuses, reads and verifies none of a context's traffic (`05-contexts.md` §5.16.1). It routes a connection by a cleartext `route_id` and carries ciphertext.
3. **A running context is its context's one authority.** It holds its context's state, MLS group secrets included, and under its operators it orders Commits by class and then arrival, one per epoch; appends application messages in arrival order; admits members; drops a removed member's role capabilities when it executes a Remove, with no revocation required; executes governance and consequence rules; enforces its capability ceiling; processes its private data; and stores its content encrypted at rest (`05-contexts.md` §5.16.2 items 1 to 12).
4. **Its context leaf.** A running context founds its MLS group with a context leaf it never joins by Welcome. That leaf authors only executed governance, TTL close, operator changes, its own Updates and replacement, re-seats on a signed request, and operator Adds, and a signature under it counts as no member's act (`05-contexts.md` §5.16.3).
5. **Operators sign its records.** An operator claims its role by signing a genesis record, and every operator is a member. A running context signs each chain entry, receipt, refusal and address record with host keys its operators list in their key-event logs and name in host assignments; a host key carries no per-context scope and is no member's device (`05-contexts.md` §5.16.4, §5.16.5). An operator change is governance that a running context verifies; moving a context is not governance.
6. **A genesis record founds a context.** Its operators sign it before their running context starts, its hash names its context, and a joiner checks it and a signed baseline before installing anything (`05-contexts.md` §5.16.6).
7. **Members are clients.** A member client keeps its own leaf's group state, a verified copy of its chain, and its sender keys; submits Commits, messages, proposals, votes, re-seat requests and resubmissions over a context link; verifies every chain entry; and decides no order, admits no member, executes no governance, and merges a Commit, its own included, only at a chain position whose entry it verified (`05-contexts.md` §5.16.7).
8. **Misconduct is provable and answered by re-founding.** Two operator-signed entries at one position prove equivocation, and a receipt with a different entry at its position proves a dropped submission (`05-contexts.md` §5.16.5, "Attribution"). Members re-found a context elsewhere from their last verified state on such a proof or on their own observation of an invalid item (`09-security-model.md` §9.9.3).

**Not in force until an open question is settled.** The specs hold back these behaviors of this record's decisions and of the records it amends, each until the `00-open-questions.md` entry named below is settled:
- "Leaves of a Commit that a context leaf authors":
  - no running context executes a governance action, and no member accepts a Commit that a context leaf authors and that carries a leaf (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 5);
  - no running context authors a TTL-close Commit (`05-contexts.md` §5.10, §5.16.3 "What it authors");
  - no member accepts a founding Commit, the Commit at position 2 that Adds one leaf for each genesis operator, so no context admits its operators (`05-contexts.md` §5.16.3 "What it authors"; `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).
- "Rate-triggered consequences": no running context executes a rate-triggered consequence, and a declared rate rule has no effect (the entry's own hold; `07-trust-validation-and-capabilities.md` §7.3.7, "Where consequences run": "no running context executes one until that question is settled").
- "Child eligibility evidence": check (b) has no defined evidence and the epoch staleness bound of §5.13.2 is not in force, so the SDK-level check of §5.13.2 item 1, which a non-compliant SDK skips, is the only eligibility check (the entry's own hold; `05-contexts.md` §5.13.2 item 3: "this bound is not in force until that entry is settled").
- "Deleting a closed context's stored content": a node deletes no blobs on an `EphemeralDeletionRequest`, and an SDK sends none (`05-contexts.md` §5.11).
- "ResetRequest delivery": tier 3 reset and Welcome-based fast-forward cannot run (the entry's own hold; `23-sync-and-offline-strategy.md` §23.5.2 states the delivery open; ADR-029 §3 and §4).
- "Push-wake over context links": a blob arriving at a listed routing ID is not in force as a trigger until that entry is settled (`10-infrastructure-and-self-hosting.md` §10.7.1 step 5), and pulling pending envelopes from its node set is not in force (§10.7.1, "Device receipt rule"; `09-security-model.md` §9.10.5).
- "How a node projects a context's content": no node holds a broadcast key or opens a stored blob (`05-contexts.md` §5.16.1), and `enable_broadcast_projection` is not in force (`18-addressability-and-deployment.md` §18.11); decryption by the origin node is not in force until that entry is settled (`10-infrastructure-and-self-hosting.md` §10.12.11), and no node decrypts a self-hosted site's assets (§10.17: "no node decrypts them until that entry is settled").
- "Creation API for a multi-operator genesis": no `create_context` call founds a context whose genesis record names more than one operator, because the exchange that gathers their signatures is undefined (`05-contexts.md` §5.2.1, §5.12.3, §5.16.6 "Who signs").
- "Saga crash recovery across running contexts": no running context runs a §17.16.4 or §6.2.4 recovery arm that drives a participant in another running context, two running contexts hosted in one node included; arms that act only on its own context's journal and reservations stand (the entry's own hold; `17-persistence-and-storage.md` §17.16.4 and `06-cross-context-communication.md` §6.2.4, "Crash recovery": "no running context runs an arm below that drives a participant in another running context"; `05-contexts.md` §5.15.4).
- "How a member learns a saga's terminal state": no member SDK awaits a saga to its end or reports its outcome, and none drives a saga in a supervisor of its own (the entry's own hold; `05-contexts.md` §5.15.4 states the question open).

**What not to build.**
- No key a node holds for a context, no signature a node makes over a context's records, no `context_key`.
- No ordering, admission, refusal or verification of a context's traffic by a node.
- No `ContextActor` and no copy of a context's state in a member's SDK. A member's app is a client of one running context.
- No member that merges its own Commit before it verifies that Commit's chain entry.
- No "first valid Commit in a chain" rule: a running context appends one Commit per epoch and refuses every other, and a member that meets an invalid chain item records its own observation of misconduct (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Commit order").
- No revocation object that a Remove requires. The ruling Alec confirmed on 2026-12-19: "a Remove needs no accompanying revocation".
- No MLS external Commit: re-seats follow `05-contexts.md` §5.16.7 "Re-seat" (`09-security-model.md` §9.7.1, "No external Commit").
- No causal DAG and no member-derived message order.
- No saga identifier minted by a supervisor: a saga's `saga_id` derives from its initiating context's chain position (`06-cross-context-communication.md` §6.2.4).
- No context running on a phone (`05-contexts.md` §5.16.1) or in a browser tab (ADR-057's scope fence: "Anything that needs `scp-runtime` is, by construction, node-side").

## What this record replaces

**ADR-049, actor per context.** ADR-049's one actor per context per SDK instance stops being where ordering and state authority live. That actor, its Supervisor and its domain handlers now run a context only as its running context, inside a node's context host. Its surviving decisions are in the table below.

**ADR-069, Node-Ordered Commits,** in full. Its decisions fare as follows:

| ADR-069 decision | Fate |
|---|---|
| 1, the node orders as Delivery Service, holding no group secret | Replaced: a running context orders and holds its group secrets (decision 3 above). |
| Its Context's Q4, the node signs chain entries and receipts under `context_key` | Replaced: operators' host keys sign records (`05-contexts.md` §5.16.5). |
| 2, priority classes outside the MLS message | Survives with three classes, Remove, re-join and arrival, which a Commit's proposals decide (`05-contexts.md` §5.16.2 item 1). ADR-069 read the class from derived `MemberLeft` and `MemberReset` leaves. |
| 3, members merge the first valid Commit per epoch | Replaced: a running context appends exactly one Commit per epoch and refuses the rest. |
| 4, a committer merges its own Commit at its position | Survives (`05-contexts.md` §5.16.7, "What it never finalizes"). |
| 5, conflicts are serial in chain order, with the `member:X` key | Survives (`07-trust-validation-and-capabilities.md` §7.3.1.1). |
| 6, a governance block of four body items | Survives (`07-trust-validation-and-capabilities.md` §7.3.1.1). |
| 7, no merge state | Survives. |
| 8, an external re-seat as a re-join Commit | Replaced: a re-seat is a re-join Commit that another member submits or a context leaf authors on a recovered device's signed request (`05-contexts.md` §5.16.7, "Re-seat"). Every external Commit is refused. |
| 9, verdicts read no clock | Survives as a requirement. `00-open-questions.md` keeps open how SCP meets it under openmls's receive-side lifetime check. |

**ADR-051, Causal-DAG Application-Event Ordering,** in full. Its §1 to §5, causal references, deterministic linearization, "No trusted sequencer", partition merge and the frontier-bound checkpoint test, give way to `05-contexts.md` §5.16.2 item 2: a running context appends application messages in arrival order, and a member derives no message order of its own (`09-security-model.md` §9.8.3). ADR-051 §6, velocity as local flow control and a suspension that a throttled member proposes, gives way to `07-trust-validation-and-capabilities.md` §7.3.7, "Where consequences run": a running context evaluates every consequence rule (`05-contexts.md` §5.16.2 item 5), and how a member verifies a rate-triggered consequence is open (`00-open-questions.md`, "Rate-triggered consequences"). Its Implementation step 1 gives way to `09-security-model.md` §9.8.3 and §9.9.3: application events stay local `ContextEvent`s outside the Merkle log. No merged spec depends on any section of ADR-051. The ADR-011 amendment in `phase-2.md`, which had its exclusion of application events end and its consequences derived at every member under ADR-051, is amended to match.

## What survives, and where its code runs

"Context side" means a running context inside a node's context host. "Member side" means a member client, which the root `AGENTS.md` integration checklist places in `crates/scp-client`. Placement follows the reviewed design `~/.claude/plans/identity-artifacts/context-runtime-design-r3.md` §6 and §7, with its amendment file, except where the merged spec differs.

| Decision | Survives as | Side |
|---|---|---|
| ADR-049 decision 1, an actor owns its context's state by move | One actor per running context | Context |
| ADR-049 decision 2, a Supervisor as a plain struct | One Supervisor per bridge instance, which dispatches identity acts as `03-identity.md` §3.10.10 is merged; a node's context host is a separate runtime that no member SDK instance builds | Bridge instance |
| ADR-049 decisions 3, 3a and 3b, cross-context sagas, their surface and admission criteria | Sagas run between running contexts over peer links (`05-contexts.md` §5.16.7, "Peer link"; `06-cross-context-communication.md` §6.2.4) | Context |
| ADR-049 decision 4 | Stays withdrawn | — |
| ADR-049 decision 5, `OwnedIdentityDid` | Unchanged in the Supervisor | Context |
| ADR-049 decision 6, `ContextCryptoProvider` deleted | Stays deleted | — |
| ADR-049 decisions 7 and 7a, async providers and the erased signer | Each side for its own providers and signer | Both |
| ADR-049 decision 8, `SequenceReservation` | A leaf's `sender_seq` (`05-contexts.md` §5.16.5) | Member |
| ADR-049 decisions 9 and 10, persistence classes and panic recovery | Unchanged | Context |
| ADR-049 decision 11, `BridgeInstanceCore` lifecycle | Bridge instances own member clients | Member |
| ADR-049 decisions 12, 13 and 16, lock-free reads, the lock-elimination gate, task drain | Unchanged | Context |
| ADR-049 decision 12a, the event channel | The Supervisor's channel; a member client's event stream is new and no spec defines it | Context |
| ADR-049 decision 14, performance | Unchanged | Context |
| ADR-049 decision 15, the crypto-state move | Historical record | — |
| ADR-049 decision 17, `IdentityActor` and the instance-built Supervisor | As `03-identity.md` §3.10.10 is merged: every identity act dispatches through the Supervisor that `CoreFields::new` builds. Whether it stays there is open (Consequences) | Bridge instance |
| ADR-051 §6, velocity and suspensions | Consequence rules run in a running context; rate triggers wait on an open question (see above) | Context |
| ADR-070, the runtime crate split | Its types, core and domain crates are a running context's code | Context |
| Governance, key-position and leaf verification | Every member client checks that each state change follows from governance state at p − 1, with `07-trust-validation-and-capabilities.md` §7.3.1.1's receiver steps and `09-security-model.md` §9.7.1's leaf checks (`05-contexts.md` §5.16.7, "What it verifies", check 5). The verifying code sits below the runtime crates, where `scp-client` can reach it | Both |
| ADR-030, checkpoints and pruning | Unchanged: a member that ADR-031 §9 lets sign creates a checkpoint and submits its Commit, which every member validates under `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6; each holder prunes its own log | Both |
| ADR-038, access keys | A running context generates a joiner's access key at its Add (`09-security-model.md` §9.17.2 item 1); members wrap and unwrap CEKs | Both |
| ADR-048, the `SCP` instance, handle affinity, bounded shutdown | Unchanged; an instance's contexts are member clients, and a computer's instance may also start a node | Member, and Context on a computer |
| ADR-052, flat-config construction (M1 to M5) | Unchanged; Decision 6's context creation becomes a running context's `Found` start in a node's context host | Both |
| ADR-056, decode-never-re-hash context identity | Survives over the `"ctx-"` id derived from a genesis hash (`05-contexts.md` §5.16.6) | Both |
| ADR-061, outlet invocation modes, seal phase, saga-open idempotency | The saga, its seal phase and its idempotency index run between running contexts (`06-cross-context-communication.md` §6.2.4) | Context |
| ADR-062, capability classification and the shipped-graph gate | Unchanged; every capability on either side is classified | Both |

## Where the reviewed design and the merged spec differ

The spec wins in cases 1 to 5 and 7. Case 6 is open (Consequences).

1. **Storage key wrap.** The design wraps a running context's state key with HPKE Base mode. `05-contexts.md` §5.16.2 item 8 wraps a storage key with HPKE Auth mode, sender and recipient both a leaf operator's host wrapping key.
2. **Context leaf init key.** The design gives a context leaf an HPKE `init_key`. `05-contexts.md` §5.16.3 gives it none, and its attestation's `init_key` field carries its `leaf_encryption_key`.
3. **Attestation key name.** The design names a host-role entry in a context leaf's attestation. `05-contexts.md` §5.16.3 names `signing_key_id` `"#host"`.
4. **Remove revocation.** The design (§3.9 and test `remove_without_revocation_is_refused`) requires a signed revocation with each Remove. `05-contexts.md` §5.16.2 item 4 requires none.
5. **Start check.** The design resolves a leaf operator's key-event log "from several nodes". `05-contexts.md` §5.16.2 "Start" requires at least three nodes.
6. **Identity actor.** The design moves the identity actor to the bridge instance and has `CoreFields` build no Supervisor. `03-identity.md` §3.10.10, as merged, keeps both as ADR-049 decision 17 states. This record does not decide which placement holds.
7. **Standing pair.** The design binds a standing-pair "request" to a genesis hash. `05-contexts.md` §5.16.6 "Standing pair" uses `id_lo`'s consent signature over a genesis hash, carried after a genesis record's operator signatures.

## Consequences

- A context whose host computer is off is unreachable, and its members queue submissions until it returns (`05-contexts.md` §5.16.7, "Offline"). Alec, 2026-10-25: "If you want redundancy for your context then operate more nodes." and "For now let's also not build multi instance contexts."
- Members trust their running context's operators for order and liveness, and verify every record. An operator that equivocates or drops a receipted submission signs its own proof.
- A Remove takes effect at its executing Commit with no revocation object. Role tokens carry no signature and live only in a context's `member_capabilities` cache (`07-trust-validation-and-capabilities.md` §7.2.1), so a running context that drops them at the Remove revokes everything they granted (`05-contexts.md` §5.16.2 item 4).
- Phones run member clients only (`05-contexts.md` §5.16.1), and so do browser tabs, because ADR-057's scope fence keeps `scp-runtime`, which a running context needs, out of the browser ("Anything that needs `scp-runtime` is, by construction, node-side"). The reviewed design (§9.3) adds a per-target gate that keeps `scp-node` and the runtime crates out of phone and browser builds, so the verifying code of the table above sits below them.
- `09-security-model.md` §9.6.3, §9.7.4.2 and §9.7.4.3 and ADR-063 decisions 8 and 13 still give nodes keys, `NodeBinding` and witness cosignatures. `~/.claude/plans/context-operation-plan.md` §2 items 10 and 11 remove them in the keri workstream's spec change; this record's "What not to build" covers only a key, signature or `context_key` a node holds or makes for a context.
- Shipped code that contradicts this record: a `ContextActor` per context in every member SDK (`lifecycle_helpers` create, `Supervisor::spawn_actor_from_welcome` join); `scp-node`'s loopback self-host Supervisor and `wire_supervisor_to_node`; node signing over a context's records; `scp-mls` `admit_and_merge_own_commit`, which merges a member's own Commit before ordering; a supervisor-minted UUID `SagaId`; the bridges' `outlet_invoke_cross_context_saga` export, which runs a saga from a member's SDK; and external re-seat code. Each goes in the workstream's code steps.
- Open questions this record does not decide:
  - Which party owns a tier 3 bridge's `wrapping_key`. `10-infrastructure-and-self-hosting.md` §10.7.1 has a node open a bridge envelope with a device key, while `05-contexts.md` §5.16.1 says a node holds no key of a context.
  - Whether `ContextExport` survives for any purpose under §5.16 (ADR-050's amendment).
  - Identity-actor placement: whether the identity actor stays in the Supervisor that every bridge instance builds (`03-identity.md` §3.10.10, ADR-049 decision 17) or moves to the bridge instance with `CoreFields` building no Supervisor, as the reviewed design proposes (difference 6).
  - The shape of the context-creation API for a multi-operator genesis: Decision 6 of ADR-052 gains the operator set, and a multi-operator genesis is a signing step before `Found`, but no record names that API's type, verb or exchange (ADR-052 Decision 6 amendment; `00-open-questions.md`, "Creation API for a multi-operator genesis").
  - The 2026-12-19 entries of `00-open-questions.md` that passages of this record and of the records it amends depend on: "Running-context append timing and class order" (decision 3; ADR-029 §5b; ADR-066 decision 5); "openmls lifetime check under running-context order" (the ADR-069 decision 9 row); "How a re-seating identity learns its re-seat lost" (decision 4; ADR-066 decision 40); "Rate-triggered consequences" (decision 3; the ADR-011 amendment; ADR-051); "Leaves of a Commit that a context leaf authors" (decisions 3 and 4; ADR-031; ADR-066 decisions 2 and 5); "Child eligibility evidence" (decision 3); "Deleting a closed context's stored content" (decision 3); "ResetRequest delivery" (ADR-029 §3 and §4); "How a node projects a context's content" (ADR-035; ADR-042); and "Saga crash recovery across running contexts" (ADR-049 §3; ADR-061 (i)).
- Gaps that no spec fills yet, each an open question: no spec states a push-wake pull mode over context links (ADR-029 §2; `00-open-questions.md`, "Push-wake over context links"), and `10-infrastructure-and-self-hosting.md` §10.7.1's device receipt rule still has a woken device pull every pending envelope from its node set; and none states how a member's SDK surfaces a saga's terminal, which it reads from its chain (ADR-049 §3a; `00-open-questions.md`, "How a member learns a saga's terminal state").

## Acceptance criteria

No story implements this record yet. The stories that ADR-069 named under the gate `gate-node-order` (SCP-351, SCP-357, SCP-361) are rewritten against it before any code step starts.
