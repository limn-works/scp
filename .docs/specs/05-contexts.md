# 5. Contexts

## 5.1 Definition

All interaction happens within contexts. There is no concept of off-context communication at the protocol level. A context is a bounded, governed space — a cryptographic entity with its own key material, event log (append-only Merkle tree), governance model, membership roster, and capability ceiling. Contexts operate in one of two modes: **Encrypted** (one MLS group per context, sender-side keys, full forward secrecy) or **Broadcast** (per-author broadcast keys, no MLS, mandatory subscriber registration). The mode is set at creation and is immutable. A group chat is a context. A collaborative quest is a context. A generated Discord alternative is a context. DMs are a two-party context. An entire app's backend is a context (or set of contexts).

**A context runs, and its members are its clients.** Each context has one running instance, its running context, which runs in a node under its operators (§5.16). A running context holds its context's rules, keys, and chain. It orders and finalizes its context's Commits and messages, admits members, and executes governance, each only as its context's rules and governance direct. A signature under a running context's own MLS leaf counts as no member's act (§5.16.3). Agents (always bound to humans, §4) act within contexts as members, and each member's SDK reaches a context as a member client that finalizes nothing (§5.16.7). Outlets (§5.4) do computing within contexts.

**Contexts are runtime objects, not infrastructure to deploy.** Creating a context is a runtime operation: its operators sign a genesis record (§5.16.6) and start its running context in a node. Contexts are created, used, and destroyed during normal application operation. A running context survives restarts of its host process, because it persists its state.

**Contexts are where apps live.** What people experience as "an app" is a composite: a context (or set of contexts) + members + outlets + data (§8.1). Long-lived contexts with no TTL host persistent applications — games, workspaces, social platforms. Ephemeral contexts with TTL host bounded tasks. The context is the app's lifecycle boundary. Protocol state (membership, roles, trust) is portable and survives app death; app state is the app's concern (§8.3).

**Every context contains:** a capability ceiling (§5.3), roles with permission sets (§5.5), a governance model (§5.9), outlets (§5.4), an optional TTL (§5.10), a memory scope (§5.11), and transparent metadata visible before opt-in (§5.7). These are all declared at creation. Contexts may be created from well-known templates (§5.12) for common patterns or from explicit parameters. Contexts can have parent-child relationships (§5.13) for sub-spaces and governed cross-context bridges.

**Two protocol-level mechanisms allow information to cross context boundaries:** outlet interfaces (§6.2) for asymmetric, structured, request/response interactions, and multi-parent child contexts (§5.13) for symmetric collaboration. Both require governance consent from all involved contexts. Agent isolation is absolute — no agent instance spans contexts (§6.1).

## 5.2 Creation

Contexts are created by accountable identities only. Anonymous or unbound entities cannot create contexts. Creating a context is an act of social infrastructure — you're defining a space where autonomous software operates on people. Contexts may be created from well-known templates (§5.12) for common patterns, or from explicit parameters for bespoke configurations. Both paths produce identical contexts; templates are the fast path.

A context's operators create it (§5.16.4): they sign its genesis record (§5.16.6), and its running context starts in `Found` mode in a node on a computer (§5.16.2, "Start"). In both modes (§5.14) a running context founds its context's MLS group with its context leaf (§5.16.3); in a broadcast context that group is the authors group (§5.14.13), and each author initializes its broadcast key (epoch 0) when it receives the author role (§5.14.2). Both modes produce a context with an event log, a governance model, and roles. The mode determines the encryption pipeline, not the context's structural properties.

### 5.2.1 Context Creation Failure Handling

Context creation is a multi-step operation that can fail at any point. The protocol requires **atomic creation semantics**: a context either fully exists or does not exist at all, and no participant observes a partly created context.

**Failure points and rollback behavior:**

| Step | Operation | Failure rollback |
|------|-----------|-----------------|
| 1 | Governance validation (ceiling policy, roles, template conformance) | No state created. Return an error to the creating operator. |
| 2 | Genesis record: every operator signs it, and `context_id` derives from its `genesis_hash` (§5.16.6). Until `00-open-questions.md` "Creation API for a multi-operator genesis" is settled, no `create_context` call founds a context whose genesis record names more than one operator, because the exchange that gathers their signatures is undefined. | Discard the unsigned genesis record (`operator_set ‖ genesis_rest`) and every signature collected for it. Return an error. |
| 3 | Start checks, then the MLS group founded with the context leaf, the join-time key, and the storage key (§5.16.2, "Start") | Destroy the MLS group state, the context leaf's keys, the join-time key, and the storage key. Return an error. |
| 4 | Chain positions 0 to 2 (genesis record, start record, founding Commit) and the founding region's leaves (§5.16.6, "Founding region"), and the operators' role capabilities | Destroy the chain, the event log, the role capabilities, and everything step 3 created. Return an error. |
| 5 | Address record publication (§5.16.5), after which the running context accepts connections and delivers each operator's Welcome | Destroy all running-context state. Return an error. |

**Rollback ordering.** Rollback proceeds in reverse creation order. Each step's rollback is idempotent: repeating the rollback of one step produces no further side effect.

**Members beyond the operators.** A creating operator adds every other initial member after step 5, by Adds its running context finalizes (§5.16.2 item 3). A failed Add leaves the created context in place.

**Node cleanup.** A node keeps each public record it stores, and no party can make a node delete one. Step 5 is the first step that publishes a record, so a failure at step 5 can leave an address record on nodes for a running context that accepts no connection. That record names no member and carries no secret.

**Creator observability.** On failure, the creating operator receives a typed error naming the failed step. No `ContextCreated` event is emitted, and no other participant observes any state from the failed creation. A failed creation's `context_id` names no context.

**Retry semantics.** Creation is safe to retry after failure. Each retry builds a new genesis record with a fresh `nonce`, so it derives a new `context_id`, and its running context draws fresh key material. No mechanism resumes a partly created context.

**Child context creation failure.** For child contexts (§5.13.3), creation failure after governance approval from one or more parents does not consume the approval. Parent governance proposals for the failed child are marked as expired (not executed), and new proposals are required for a retry. This prevents a failed child creation from silently consuming any parent's governance approval.

## 5.3 Capability Ceiling

Every context declares a capability ceiling at creation: the maximum set of things that can happen in this space. This ceiling bounds what outlets can do, what roles can grant, and what agents can exercise. Standard capability categories include:

- **`messaging`** — text and structured data exchange
- **`outlet:query`** — invoking context-registered Query outlets (§5.4.2)
- **`outlet:call`** — invoking context-registered Action outlets (§5.4.2)
- **`media:voice`** — real-time voice communication (§10.9.1)
- **`media:video`** — real-time video communication (§10.9.1)
- **`media:screen_share`** — screen sharing (§10.9.1)
- **`outlet:interface`** — cross-context outlet interface exposure (§6.2)
- **`context:child:create`** — creating child contexts (§5.13)
- **`member:ban`** — governance-level member removal (ban/unban). Gates whether governance can execute `RevokeAccess` / `RestoreAccess` against members (§5.9). Without this capability in the ceiling, governance cannot ban members regardless of governance model.

Media capabilities (`media:*`) enable the delegated media transport model (§10.9.1) where the context establishes identity, trust, and governance while media flows over WebRTC/DTLS-SRTP. A context without media capabilities in its ceiling cannot initiate voice or video sessions regardless of participant roles.

Capability categories apply uniformly across context modes. `messages:read` and `messages:write` retain the same abstract meaning in both Encrypted and Broadcast modes — the `ContextMode` determines the encryption pipeline, not the capability semantics. A `messages:write` UCAN in an Encrypted context authorizes MLS-encrypted message sending; the same capability in a Broadcast context authorizes broadcast-key-encrypted publishing.

Every context also declares a **ceiling policy** at creation — whether the ceiling can change and how. The ceiling policy itself is immutable (locked at creation, cannot be changed). Two policies are available:

- **`immutable`** (default for all well-known templates): Ceiling cannot change after creation. To expand capabilities, create a new context and migrate (§5.11A). Strongest security guarantee — members know the ceiling they opted into is permanent.
- **`governed`**: Ceiling can be modified through the context's governance model (admin, multi-sig, consensus). A change takes two Commits (§5.3.2): an earlier Commit records the proposal in the event log, and a later Commit executes it. Every member therefore holds the recorded proposal for at least one epoch before the new ceiling takes effect, and may leave in that time. One epoch can be short, because the Commit right after the recording Commit can execute the change.

The ceiling policy is visible in context metadata (§5.7) before opt-in. A prospective member sees both the current ceiling and the policy governing changes.

**Economic policy is orthogonal to capability ceiling.** Ceiling governs what CAN happen; economic policy (§19.3) governs what it COSTS. Economic policy is not a ceiling category — it does not restrict or expand what actions are available, only what they cost.

### 5.3.1 Exhaustive Capability Categories

The following is the complete enumeration of the **built-in** capability categories available for context ceiling declarations. These are the only built-in category strings. A ceiling array MAY also contain well-formed **custom** capabilities (§5.3.1.1, §7.2) defined outside this table. SDKs MUST reject any ceiling entry that is neither a recognized built-in category nor a well-formed custom capability at context creation time.

| Category | Description | Gated by |
|----------|-------------|----------|
| `messages:read` | Read messages in the context | Role permission |
| `messages:write` | Send messages to the context | Role permission |
| `outlet:register` | Register, change, or remove an outlet in the context by an outlet Commit (§5.4, "Registration and its policy") | Role permission; a change the context's outlet registration policy routes needs a governance vote instead |
| `outlet:query:*` | Invoke any registered Query outlet (§5.4.2) | Role permission |
| `outlet:query:{outlet_id}` | Invoke a specific Query outlet (parameterized) | Role permission |
| `outlet:call:*` | Invoke any registered Action outlet (§5.4.2) | Role permission |
| `outlet:call:{outlet_id}` | Invoke a specific Action outlet (parameterized) | Role permission |
| `member:invite` | Invite new members to the context | Role permission + governance |
| `member:remove` | Remove members from the context | Role permission + governance |
| `member:ban` | Ban members (revoke read access) | Role permission + governance |
| `role:assign` | Assign or change member roles | Role permission + governance |
| `media:voice` | Real-time voice communication (§10.9.1) | Role permission |
| `media:video` | Real-time video communication (§10.9.1) | Role permission |
| `media:screen_share` | Screen sharing (§10.9.1) | Role permission |
| `outlet:interface` | Cross-context outlet interface exposure (§6.2) | Role permission |
| `context:child:create` | Create child contexts (§5.13) | Role permission |
| `governance:propose` | Submit governance proposals (§5.9) | Role permission |
| `governance:vote` | Vote on governance proposals (§5.9) | Role permission |
| `context:close` | Close context permanently (§5.4) | Role permission + governance |
| `metadata:edit` | Edit context operational metadata (§5.7) | Role permission + governance |

**Parameterized categories.** `outlet:query:{outlet_id}` and `outlet:call:{outlet_id}` are the parameterized categories — they restrict invocation to a specific outlet. `outlet:query:*` grants invocation of all registered Query outlets; `outlet:call:*` grants invocation of all registered Action outlets. An `outlet:query:*` wildcard ceiling entry **covers** all `outlet:query:{outlet_id}` capabilities; an `outlet:call:*` wildcard ceiling entry **covers** all `outlet:call:{outlet_id}` capabilities (wildcard coverage; distinct from the parsing rule in §5.3.1.1, under which no wildcard is ever inferred from a non-wildcard string). The two stems are independent: `outlet:query:*` does NOT grant any `outlet:call:*` capability, and vice versa (§5.4.2 classification, §6.2 amplification rule).

**Category validation.** At context creation, the SDK validates that every entry in the ceiling array is well-formed per the ceiling-entry grammar below (§5.3.1.1). Built-in categories are matched exactly (case-sensitive); custom capabilities are accepted only when well-formed. Any entry that is neither a recognized built-in category nor a well-formed custom capability causes creation to fail with `InvalidCeilingCategory` error. This prevents forward-compatibility issues where an old SDK creates a context with built-in categories it cannot enforce, and it forecloses ambiguous custom entries that would otherwise require silent interpretation.

#### 5.3.1.1 Ceiling-Entry Grammar

A ceiling entry is **exactly one** of the following well-formed shapes:

1. **A built-in category** — one of the strings in the §5.3.1 table, matched exactly and case-sensitively (including the parameterized `outlet:query:{outlet_id}` / `outlet:call:{outlet_id}` and the resource wildcards `outlet:query:*` / `outlet:call:*`).
2. **A custom capability** of the form `{resource}:{action}` (§7.2) — the entry contains **exactly one** colon, and both `{resource}` and `{action}` are non-empty **kebab-case tokens**: lowercase ASCII alphanumerics and hyphens, `[a-z0-9-]+` (this charset is defined here — §5.3.1.1 is the authoritative definition — and is consistent with the kebab-case naming convention for capability URIs in §7.3.4.1). Neither token may contain a colon (`:`), an asterisk (`*`), whitespace, or any other character outside the kebab-case charset.
3. **An explicit resource wildcard** of the form `{resource}:*` — grants every action under `{resource}`. Here `{resource}` is a non-empty kebab-case token (same `[a-z0-9-]+` charset, no `:`, no `*`, no whitespace) and the action segment is the **single literal `*`**. The `*` is permitted **only** as the entire action segment of a wildcard entry: an `*` appearing in the resource position (e.g. `*:read`), or as a substring of either token (e.g. `pay*ments`, `payments:wr*`), is malformed → `InvalidCeilingCategory`. A bare `*` or `*:*` therefore never names “all resources” — there is no resource wildcard.

There is **no implicit or silent wildcard.** A wildcard must be written explicitly as `:*`.

**No privileged-built-in collision.** A custom entry (shape 2 or shape 3 above) is valid only if it does not name a built-in capability under **any** spelling. A custom entry's string MUST NOT denote a built-in capability — neither a built-in's user-facing colon form (e.g. `outlet:query:*`, `outlet:call:*`, `outlet:call:{outlet_id}`, `messages:read`) nor its canonical UCAN form (e.g. `outlet_query:*`, `outlet_call:*`, `context_child:create`), including the parameterized `outlet_query:{outlet_id}` / `outlet_call:{outlet_id}` families for any concrete `outlet_id`. A custom entry that names a built-in under any spelling MUST be rejected at context creation with `InvalidCeilingCategory` (e.g. a custom whose string is `outlet_call:*` — which denotes the `outlet:call:*` built-in — is rejected). This is enforced by **canonical resolution**, not by a denylist of forbidden spellings: an entry is admitted as a custom only if resolving its string through the protocol's single canonical capability parser (`Capability::new`, defined in code at `crates/scp-protocol/src/context/roles.rs`) does **not** yield a built-in capability. Because that parser is the sole authority on which strings denote built-ins — recognizing every built-in in both colon and UCAN spelling, and the parameterized `outlet_query:{outlet_id}` / `outlet_call:{outlet_id}` families for any id — the rule is **closed by construction**: it covers every built-in spelling uniformly and extends automatically to any built-in added later, with no spelling enumeration to maintain. Resolution is applied at the point a custom is admitted, rather than testing only the entry's projected UCAN string, because the masquerade it prevents — a custom that is a distinct ceiling entry yet presents a built-in's privilege when the ceiling is consumed for capability minting — arises specifically from a `Capability` custom value (including one materialized directly from an untrusted, deserialized ceiling that never passed through the colon parser at create time). The clause is stated here as the authoritative, normative invariant so the validator can cite §5.3.1.1 and a custom capability can never masquerade as a privileged built-in.

**No built-in-resource wildcard shadow.** A custom **shape-3 wildcard** `{resource}:*` is additionally invalid when `{resource}` is the **resource token of any built-in capability** — i.e. the `{resource}` projection (the segment before the colon in a built-in's canonical UCAN form) of any built-in (e.g. `member`, `messages`, `media`, `outlet_query`, `outlet_call`, `role`, `governance`, `context`, `metadata`). This set is defined by the built-in capabilities themselves — the resource token of each built-in — and is **generated** from them, never a hand-maintained enumeration, so it extends automatically as built-ins are added and cannot drift from the actual built-in set. Canonical resolution alone does not catch this case: a string such as `member:*` does **not** resolve to a built-in (there is no `member:*` built-in — only `member:invite`, `member:remove`, `member:ban`), so `Capability::new("member:*")` keeps it a `Custom` and the no-collision rule above admits it. Yet because ceiling wildcard coverage treats a stored `{resource}:*` entry as covering **every** action under `{resource}`, an admitted `member:*` would silently grant the privileged built-in actions in that family (e.g. `member:ban`, which gates the governance `Revoke` action — see §7) when the ceiling is consumed for capability minting. Such a custom wildcard MUST therefore be rejected at validation with `InvalidCeilingCategory`. This is **closed by construction** over the built-in resource-token set (the same `{resource}` projection that ceiling wildcard coverage matches against), not a hardcoded denylist, so it extends automatically to any built-in added later — consistent with the "no silent wildcard / a custom can never present built-in privilege" invariant above. A custom **non-wildcard** action under a built-in resource (shape 2 — e.g. `member:promote`, `messages:archive`) remains **valid**: it grants only itself via exact match and never the built-in actions. A custom wildcard over a **non-built-in** resource (e.g. `payments:*`, `a-b-c:*`) likewise remains **valid**.

A **single-token custom with no action** (e.g. `payments` — no colon, no action segment) is **malformed** and MUST be rejected at context creation with `InvalidCeilingCategory`. It MUST NOT be silently interpreted as `payments:*` or any other capability — silent widening would defeat the legibility tenet (§5.7), under which members see the exact ceiling they opt into.

A custom ceiling entry contains **exactly one** colon (the separator between resource and action). An entry with no colon, or with more than one colon (e.g. `payments:read:write`), is malformed → `InvalidCeilingCategory`. (This single-colon rule is specific to ceiling entries; it is *not* the multi-segment parsing used for capability/delegation URIs elsewhere, e.g. §7.3.4.)

Ceiling-entry strings are subject to the same string sanitization as other context string fields (§9.1A): implementations MUST reject any entry containing control characters (U+0000–U+001F, U+007F–U+009F), HTML-special characters (`<`, `>`, `&`, `"`, `'`), or whitespace, and MUST reject any entry exceeding the 256-byte string length cap that applies to context string fields (per the §9.1A "String field validation" table in §5.9). Whitespace is never permitted inside the `{resource}` or `{action}` tokens — this already follows from the kebab-case charset above. Any other unrecognized or ill-formed string (empty resource, empty action, a token outside the kebab-case charset, a stray `*`, etc.) is likewise rejected with `InvalidCeilingCategory`.

### 5.3.2 Governed Ceiling Change Protocol

When a context uses the `governed` ceiling policy, a ceiling change is a `ModifyCeiling` governance action, and it takes two Commits, by Alec's ruling of 2026-10-19 (ADR-066 decision 20):

1. **Proposal sent.** The proposer sends the `ModifyCeiling` proposal, which names the new ceiling, to every current member as a proposal message (§5.9.1). Under a `Threshold` model the new ceiling MUST contain `governance:vote`: a member refuses such a proposal when it is proposed and again before the action executes (`ContextError::CeilingExcludesSignerCapability`), as creation refuses a `Threshold` model whose ceiling lacks it, because a signer votes only while it holds `GovernanceVote` and no signer of such a context could vote again (ADR-031 §6).
2. **Proposal recorded.** A Commit records the proposal. Its governance block carries the proposal's block proposal record and no votes, and its one leaf is a `GovernanceProposalRecorded` leaf that carries the proposer's identifier, `anchor_seq`, `proposal_id`, and the proposal's `action_bytes` (`07-trust-validation-and-capabilities.md` §7.3.1.1). Only the proposer sends this recording Commit: every receiver rejects one whose committer is not the proposer (§7.3.1.1 step 1.3), so no member records record a proposal in another member's name or replaces a member's recorded proposal with an older proposal that member signed. The proposer's SDK sends it when it creates the proposal, so recording needs no operation of its own. The recording Commit needs no approvals in any model, carries no Add or Remove proposal, and changes neither the ceiling nor any right, so its one GroupContextExtensions proposal changes only `log_head_hash`, and `key_positions_hash` when the Commit is a re-seated leaf's first Commit (§5.13.3 rule 11; `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6). Every member that processes it holds the proposed ceiling, whether or not the proposal message reached it.
3. **Leaving before execution.** From the recording Commit until the executing Commit, any member MAY leave the context if it disagrees with the change. The existing ceiling stays in effect until the Commit that executes the proposal.
4. **Executed by a later Commit.** A receiver rejects a Commit that executes a `ModifyCeiling` whose `proposal_id` is in no entry of its `recorded_proposals`, which only an earlier Commit's `GovernanceProposalRecorded` leaf fills (§7.3.1.1 step 1.3). A recording and an execution therefore never share a Commit, and every member holds the recorded proposal for at least one epoch before it executes. One epoch can be short: under `SingleAdmin`, which needs no votes, the Commit right after the recording Commit can execute the change. A running context refuses to execute a `ModifyCeiling` that its own state holds no entry for, with `ContextError::ProposalNotRecorded`, and sends no Commit.
5. **In effect from the executing Commit.** The new ceiling is in effect from the Commit that executes the `ModifyCeiling`. That Commit's `GovernanceActionExecuted` leaf records the change, and its GroupContextExtensions proposal carries the new `ceiling_hash` (§5.13.3 rule 11). No period runs between approval and effect, so every member applies the new ceiling at the same Commit, and no receiver reads a clock to decide it (ADR-066 decisions 10 and 18).
6. **A recorded proposal that never executes.** The expiry of §5.9.1 ends a proposal's voting window at each member's engine, by that engine's own clock, so no receiver can apply it to the recorded set (ADR-066 decision 10). A recorded proposal instead leaves `recorded_proposals` at the first Commit that does one of these: executes it; executes any other `ModifyCeiling`, after which the conflict rule (§7.3.1.1 "Conflicts") makes every other recorded `ModifyCeiling` unexecutable, because each was anchored no later than its own recording; records a later `ModifyCeiling` from the same proposer, which replaces it; or removes its proposer. A recorded `SetEconomicPolicy` or `SetNodeList` neither replaces nor removes it (§5.9 invariant 5). The set therefore holds at most one `ModifyCeiling` proposal per member.
7. **Kept through pruning and join.** A checkpoint's `ContextStateSnapshot` carries `recorded_proposals` (ADR-030 §1, as ADR-066 amends it), and a member client keeps them with the rest of its governance state (§5.16.7, "What it keeps"). A member that installs a Welcome adopts the snapshot its join bundle carries (§5.16.6, "Join bundle") only when its digest equals the `state_snapshot_hash` of a `Checkpoint` leaf included under the committed log head, and every member computed that snapshot from its own state and checked that digest before it merged the checkpoint Commit (§5.13.3 rule 14, ADR-066 decision 27), so that member accepts and rejects the same executing Commits as a live member.
8. **Capabilities after a change.** From its executing Commit on, a member holds a capability only when its context's ceiling in effect contains it, no full block or suspension of the member denies it, and either its assigned role's genesis definition gives it or it is `governance:vote` or `governance:propose` and the member is in its context's signer set (`07-trust-validation-and-capabilities.md` §7.2.2). A ceiling change rewrites no role definition and no signer set. A later `ModifyCeiling` that adds a capability back therefore restores it to every member whose role or place in the signer set gives it and whom no block or suspension denies it. A UCAN whose attestations name a capability outside a lowered ceiling fails step 8 of `07-trust-validation-and-capabilities.md` §7.2.1 at its next presentation, so an SDK re-validates each cached UCAN against its context's current ceiling before its next action.

## 5.4 Outlets

Contexts provide **outlets**: stateless functions that agents invoke. Outlets have no identity, no agency, no ability to initiate. They take input and return output. They are scoped to their context and cannot span contexts.

Outlets are the protocol's answer to "what about bots?" — anything that would have been a bot in a traditional system is an outlet in SCP. The critical difference: outlets cannot act, only respond. All agency flows through accountable agents.

**Terminology rationale.** The protocol uses "outlet" where ecosystems such as MCP and function-calling LLMs use "tool". The two words describe the same wire shape (stateless input→output functions gated by schema and capability) but carry different connotations. "Tool" is agent-centric — an instrument an agent wields. "Outlet" is context-centric — a socket the context exposes, which the context governs. SCP's security boundary is the context, not the agent, so the context-centric word is the one that matches the protocol's invariants. The rename is a hard break: there are no deprecation aliases, no migration period. External interop surfaces that use the MCP vocabulary (§8.5) translate lexically at the boundary in `scp-mcp`; inside SCP everything is an outlet.

Outlet registrations include:

- **Kind.** `OutletKind::Query` (read-only, idempotent, cacheable) or `OutletKind::Action` (may mutate, never cached). See §5.4.2. The default is `Action` — fail-safe.
- **Schema.** Input and output types (MCP-compatible JSON Schema — see §8.5). Machine-readable, self-documenting.
- **Implementation hash.** Content-addressable reference to the outlet's implementation. Any change to the implementation produces a new hash.
- **Test vectors.** Known input-output pairs that define correct behavior. Any agent can call the outlet with test inputs and verify outputs match. This enables continuous integrity verification (§7.3.3).
- **Operator.** The identity accountable for the outlet. Outlet misbehavior traces to that identity.
- **Context read.** Which areas of context content the outlet's executor reads, one bit each: the messages, the event log, the membership, and the outlet registry. The outlet is invoked through a handle that denies every read outside the areas it declares (§5.4.1, `reads_context`).
- **Declared capabilities.** The capabilities of the invoker that the outlet's executor exercises through the invoker's handle. The handle denies every capability that no capability the outlet declares covers (§5.4.1, `declared_capabilities`; coverage as §5.3.1 defines it for the ceiling).
- **Cost metadata (optional).** Per-invocation cost declared by the outlet via an `OutletCost` struct (§5.4.1), additive with context-level costs (§19.3). An outlet calling an external API can pass through its cost. Outlet costs carry their own payee identifier, which may differ from the context payee. Outlets without cost metadata are free. Query outlets MUST declare either no cost or a zero-amount cost (§5.4.2 structural floor).

Outlet mutations (implementation hash change, schema modification, test vector update, kind change) are recorded in the context's verifiable event log (§7.3.1). Silent outlet modification is not possible — any change is visible to all context members.

**Registration and its policy.** An outlet is registered, changed, or removed only by a Commit that carries the leaf recording the change: `OutletRegistered` for a new `outlet_id`, `OutletUpdated` for a registered one, and `OutletRemoved` (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6). Every member therefore holds the same outlets at every epoch, and the checkpoint snapshot's `outlets` derives from commit-ordered leaves. There is one mechanism, and the context's outlet registration policy decides which path a change takes. A holder of `outlet:register` sends an outlet Commit carrying the leaf, with no vote. A change the policy routes executes only as a `RegisterOutlet` or `RemoveOutlet` governance action under the governance model's approvals, and that action's executing Commit derives the same leaf. Alec ruled on 2026-10-20: "If we can't differentiate then do it by role. But it would be nice to differentiate by some context config so that certain outlet additions, likely by capability or read access, get sent to vote" (ADR-066 decision 31). Alec ruled on 2026-10-21: "Yes to all granularity options/rule list for outlets" (ADR-066 decision 35). The rule list below and every field it reads are the architect agent's design under those rulings.

The policy is `OutletRegistrationPolicy { rules }`, a list of rules whose RFC 8785 form is at most `MAX_OUTLET_POLICY_BYTES` (4,096; `09-security-model.md` §9.18.10). A rule names the changes it reads, conditions on the registration header, and what a change it matches requires:

```
OutletRegistrationPolicy {
  rules:            Vec<OutletRegistrationRule>, // In no order: every rule that matches applies.
}

OutletRegistrationRule {
  changes:          Vec<OutletChange>,       // The changes the rule reads. Empty = every change.
  updated_fields:   Vec<OutletField>,        // An Update matches only when it changes one of these. Empty = any.
  kinds:            Vec<OutletKind>,         // Holds for a header of one of these kinds. Empty = either kind.
  reads_any:        u8,                      // ContextReadAreas mask (§5.4.1). Holds for a header whose
                                             // reads_context shares a bit with it. 0 = any.
  capabilities_any: Vec<String>,             // Holds for a header that declares a capability one of these
                                             // covers or is covered by. Empty = any.
  price_above:      Option<OutletPriceFloor>,// Holds for a cost above the floor or in another currency.
  payee_differs:    bool,                    // True: holds for a cost whose payee is not operator_did.
  dynamic_price:    bool,                    // True: holds for a cost that carries a cost_formula.
  operator_not_in:  Option<Vec<Identifier>>, // Holds for a header whose operator_did is not listed.
  requires:         OutletApproval,          // What a change the rule matches needs.
}

OutletChange      { Add, Update, Remove }
OutletField       { Kind, ReadsContext, DeclaredCapabilities, Name, Description, Operator,
                    Schema, Implementation, TestVectors, Cost, Catalog }
OutletPriceFloor  { currency: CurrencyCode, amount: Amount }
OutletApproval    { Vote, Role { roles: Vec<RoleName> } }
```

A rule matches a change when the change is one of its `changes` and every condition it sets holds; a condition left empty, zero, false, or absent holds for every change. A header condition holds when one header the change touches meets every header condition of the rule: the header an Add adds, the header an Update replaces or the one replacing it, or the header a Remove removes, so a change that loosens an outlet and one that tightens it are read alike. An Update changes an `OutletField` when that field's term of the V3 preimage (§5.4.1) differs between the replaced header and the replacing one, and `updated_fields` never holds for an Add or a Remove. `price_above` holds for a `cost` with a positive `amount` whose `currency` differs from the floor's or whose `amount` exceeds the floor's, because the protocol has no exchange rate between two currencies and a comparison it cannot make reads as a match. `capabilities_any` holds when some listed capability and some declared capability are equal or either covers the other under the coverage relation §5.3.1 defines for the capability ceiling, so a rule that lists `outlet:call:treasury` matches an outlet that declares `outlet:call:*`, and a rule that lists `outlet:call:*` matches an outlet that declares `outlet:call:treasury`. Each `capabilities_any` entry is a canonical §5.3.1 name, as each `declared_capabilities` entry is, and a policy holding any other entry is malformed, so no rule names a capability that no header can carry.

Every rule that matches applies. When one requires `Vote`, the change executes only as a `RegisterOutlet` or `RemoveOutlet` governance action under the governance model's approvals, an Update as a `RegisterOutlet` that names the registered `outlet_id`. Otherwise the committer of the outlet Commit holds `outlet:register` and a role that every matching `Role` rule lists; when the committer's role is missing from one of them, it cannot send the outlet Commit and the change executes only as the governance action. When no rule matches, `outlet:register` suffices, and an empty list sends no change to a vote. No rule overrides another and the list has no order, so a rule added to the policy never loosens what the others require. A receiver refuses an Update whose replacing header's `registered_at` does not exceed the replaced header's, so an Update cannot restore an older header the operator signed; both headers are in the committed log, so every member decides alike. A Remove followed by an Add of an older header the operator signed is two changes, and the policy routes each by its rules for that change.

Each condition reads a field of the signed header, which a receiver checks from the leaf or the action. `kind` stands for the capability family the outlet exposes: a Query outlet is invoked under `outlet_query` and runs under the `ReadOnlyInvocation` guard, and an Action outlet is invoked under `outlet_call` and may change context state (§5.4.2). Across contexts, the accepted interface is the target context's grant to invoke its outlet, and a token is required only when the outlet declares a capability (`06-cross-context-communication.md` §6.2.4, "`ucan_proof_id` nullability"). An outlet holds no capability of its own, because its executor acts through the invoker's handle under the invoker's role and capabilities; `declared_capabilities` names the ones that handle lets the executor exercise, and `reads_context` names the areas of context content it lets the executor read, so a rule routes by capability and by read access, the two keys Alec's ruling of decision 31 names. The policy is the required `outlet_registration_policy` field of the genesis `ContextParams`, with no default, because a default would choose for the creator which outlets bypass a vote (`.docs/standards/construction.md`). Only a `SetOutletRegistrationPolicy` governance action changes it, under the model's approvals. The committed `governance_state_hash` commits it (§5.13.3 "Governance state"), so a joiner decides which changes need a vote as every other member does. A Commit cannot change the policy and use it at once: the policy a receiver applies is the one in its state before the Commit.

The leaf and the action carry the registration header of §5.4.1, not the registration, because the two schemas of one registration may reach 128 KiB, beyond `MAX_GOVERNANCE_LEAF_BYTES` (`09-security-model.md` §9.18.A). The registrant sends the full `OutletRegistration` to the context as an MLS application message in the epoch the Commit creates. A member that lacks the body of a registered outlet, a joiner included, requests it from any member by application message. A member accepts a body only when every field the header carries equals the body's, every hash the header carries equals the hash §5.4.1 computes from the body, SHA-256 of the body's `signature` equals the header's `signature_digest`, and that signature verifies over the V3 digest as log-anchored evidence (`09-security-model.md` §9.7.1): under the key that held the operator's `#active` as `Current` at the position the registration's `key_state_head` names. A key the operator's state now lists `Superseded` or `Retired` keeps the signature valid, so a member that verifies the body after the operator rotates `#active` reaches the verdict of a member that verified it before; a key listed `Compromised{from: N}` follows that row's first-seen test (ADR-066 decision 33). A member that cannot resolve the operator's key state through that position does not yet hold such a body. Until it holds such a body, the member treats the outlet as registered and does not invoke it. The receiver of the Commit does not verify the operator's signature (`07-trust-validation-and-capabilities.md` §7.3.1.1, "With an outlet change"), because the operator need not be a member and two members that had adopted different heads of the operator's key-event log would reach different verdicts on one Commit.

### 5.4.1 Outlet Registration Wire Format

Outlet registrations are serialized as MessagePack (§17.5) and stored in the context's outlet registry.
**Reserved outlet ids.** `send_message`, `read_messages` and `list_members` are reserved. They name the built-in tools an MCP server exposes for every context beside the context's outlets (`08-products-and-apps-in-the-graph.md` §8.5). If an outlet could carry one of these ids, it would be listed under a built-in's name, and a call meant for the outlet could run the built-in. A registration whose `outlet_id` is reserved is invalid, and a member refuses an outlet leaf, a `RegisterOutlet` action or a registration body that carries one.

The canonical structure:

```
OutletRegistration {
  outlet_id:        String,          // Unique within the context. Format: [a-z0-9_-], max 128 chars.
                                     // Not a reserved outlet id (see "Reserved outlet ids" above).
  kind:             OutletKind,      // Query or Action. See §5.4.2. Absent = Action (fail-safe).
  reads_context:    u8,              // ContextReadAreas the executor reads (below). Absent = 0x0F (fail-safe).
  declared_capabilities: Vec<String>, // §5.3.1 capability names the executor exercises through the invoker's
                                     // handle, ascending by UTF-8 bytes, no repeats. MessagePack, its array
                                     // header included, at most MAX_OUTLET_CAPABILITIES_BYTES (2,048).
  name:             String,          // Human-readable name. Max 256 UTF-8 bytes.
  description:      String,          // Outlet description. Max 4096 UTF-8 bytes.
  operator_did:     Identifier,      // The identity accountable for this outlet.
  schema: {
    input:          JSONSchema,      // MCP-compatible JSON Schema for input. Max 64 KiB serialized.
    output:         JSONSchema,      // MCP-compatible JSON Schema for output. Max 64 KiB serialized.
    aggregate:      Option<JSONSchema>, // The terminal streamed aggregate's shape (§5.4.5). Absent = nil.
                                     // Max 64 KiB serialized.
  },
  implementation_hash: [u8; 32],    // SHA-256 of the outlet's implementation artifact (see below).
  test_vectors:     Vec<TestVector>, // Known input-output pairs. Min 0, max 100.
  cost:             Option<OutletCost>, // Per-invocation cost (§19.3). Query outlets: amount == 0.
  message_catalog:  Vec<MessageTemplate>, // Wire-time message catalog. ≤ 256 entries, each template
                                     // ≤ 1 KiB UTF-8. Covered by the V3 signature preimage via
                                     // `catalog_hash` (below).
  registered_at:    u64,             // Unix timestamp (seconds) of registration.
  key_state_head:   [u8; 32],        // The operator's key-state position when it signed (§9.7.1 log-anchored).
  signature:        ScpSignature, // The operator signs the V3 canonical digest below.
}

OutletRegistrationHeader {         // What an outlet leaf and a RegisterOutlet action carry (§5.4).
  outlet_id:        String,
  kind:             OutletKind,      // Encoded as kind_byte.
  reads_context:    u8,
  declared_capabilities: Vec<String>,
  name:             String,
  description_hash: [u8; 32],
  operator_did:     Identifier,
  schema_hash:      [u8; 32],
  implementation_hash: [u8; 32],
  test_vectors_hash: [u8; 32],
  cost:             Option<Bytes>,   // MessagePack(cost), at most MAX_OUTLET_COST_BYTES; nil when absent.
  catalog_hash:     [u8; 32],
  registered_at:    u64,
  key_state_head:   [u8; 32],
  signature_digest: [u8; 32],        // SHA-256 of the registration body's signature.
}

ContextReadAreas {                  // A bit set. A value with any other bit set is malformed.
  MESSAGES        = 0x01,            // The context's messages.
  EVENT_LOG       = 0x02,            // The context's event log.
  MEMBERSHIP      = 0x04,            // The context's membership and roles.
  OUTLET_REGISTRY = 0x08,            // The context's outlet registry.
}

OutletKind {
  Query,   // Read-only, idempotent, cacheable. ReadOnlyInvocation guard applies (§5.4.2).
  Action,  // May mutate context state. Never cached.
}

TestVector {
  input:            Value,           // MessagePack value matching the input schema. Max 64 KiB as JSON text.
  expected_output:  Value,           // MessagePack value. Verification uses structural comparison,
                                     // not byte equality (§7.3.3). Max 64 KiB as JSON text.
  description:      String,          // Human-readable description of what this tests. Max 4096 UTF-8 bytes.
}

MessageTemplate {
  key:              String,          // Catalog key. Regex `^[a-z][a-z0-9-]{0,63}(\.[a-z][a-z0-9-]{0,63})*$`.
                                     // At most 256 bytes. Unique within a catalog.
  template:         String,          // Pure UTF-8 string. NO interpolation slots. Max 1024 bytes.
}

OutletCost {
  amount:           Amount,          // Cost per invocation in smallest currency unit.
  currency:         CurrencyCode,    // ISO 4217 or protocol-defined.
  payee:            Identifier,      // Who receives payment. May differ from operator_did.
  cost_formula:     Option<String>,  // Optional pricing formula identifier for dynamic pricing (§19.4).
}
```

**Implementation hash target.** The `implementation_hash` is `SHA-256(canonical_artifact)` where `canonical_artifact` depends on the outlet type:

| Outlet type | Hash target | Description |
|-----------|-------------|-------------|
| Statically deployed (WASM, container) | SHA-256 of the binary artifact | The compiled WASM module or container image digest. Deterministic builds ensure the hash is reproducible. |
| Source-available | SHA-256 of the source archive | A tar.gz of the source tree, files sorted lexicographically, normalized line endings (LF). |
| Remote service (API-backed) | SHA-256 of the OpenAPI/JSON Schema spec | The canonical JSON serialization (RFC 8785) of the outlet's API specification. |
| LLM-backed (non-deterministic) | SHA-256 of the system prompt + model identifier | `SHA-256(model_id || ":" || system_prompt_utf8)`. Changes to the model or system prompt change the hash. |

The hash target type is NOT stored in the registration — the operator chooses what constitutes their implementation artifact. The hash provides a change-detection mechanism, not a verification mechanism. Verifiers detect changes (hash differs from registration); they do not verify what the hash covers.

**Signature scope.** The operator signs

```
SHA-256(
  "SCP-OUTLET-REGISTRATION-V3:"
  || context_term
  || BE32(len(outlet_id)) || outlet_id
  || kind_byte
  || reads_context_byte
  || capabilities_hash
  || BE32(len(name)) || name
  || description_hash
  || BE32(len(operator_did)) || operator_did
  || schema_hash
  || implementation_hash
  || test_vectors_hash
  || cost_hash
  || catalog_hash
  || registered_at_be
  || key_state_head
)
```

where:

- `context_term` is 32 bytes, fixed width, and names the context the operator offers the outlet in (ADR-066 decision 42). The header does not carry it: a receiver supplies its own context's term, so a header signed for another context fails the signature check. For a header that a Commit after genesis carries, the term is the context's `genesis_hash` (§5.16.6). For a genesis outlet, a header that the genesis `ContextParams` list in `outlets` (§5.12.3.5), the term is `SHA-256("SCP-OUTLET-GENESIS-CONTEXT-V1:" || set_digest || rest_digest_0)`, because `genesis_hash` commits `params_hash` and so the outlet's own signature. `set_digest` is that of §5.16.6, and `rest_digest_0` is the `rest_digest` of §5.16.6 computed with `params_hash` replaced by SHA-256(`c_0`), where `c_0` is the RFC 8785 form of the genesis `ContextParams` in which each `outlets` entry keeps every header element and has its `signature_digest` element replaced by 32 zero bytes, the last 64 hexadecimal characters of the entry. A receiver chooses the term by where the header's bytes came from: the genesis term for bytes equal to an entry of the genesis `outlets`, and `genesis_hash` for every other header; a wrong choice fails the signature check. A genesis outlet's operator signs before `genesis_hash` exists, so its signature names the founders, the nonce, every parameter and every genesis outlet's terms but not the signatures' bytes, and founders who all sign a second genesis record that differs only in a genesis outlet's signature bytes found a second context, with the same founders, parameters and outlet terms, in which the header verifies; an operator that requires its signature to name the context itself registers after founding, where the term is `genesis_hash`.
- `kind_byte` is `0x00` for Query and `0x01` for Action (fixed 1-byte width).
- `reads_context_byte` is the `reads_context` bit set, `0x00` to `0x0F` (fixed 1-byte width).
- `capabilities_hash = SHA-256(MessagePack(declared_capabilities))` (32 bytes, fixed width); an empty list hashes the 1-byte value `0x90`.
- `BE32(n)` is `n` encoded as a 4-byte big-endian unsigned integer; this length prefix precedes every variable-length field (`outlet_id`, `name`, `operator_did`) so that concatenation is unambiguous and two registrations with different field splits can never produce the same preimage.
- `description_hash = SHA-256(description_utf8_bytes)` (32 bytes, fixed width). The `description` field is operator-authored prose displayed to prospective invokers; committing `description_hash` into the V3 preimage binds the prose to the registration signature so a silent operator edit to `description` produces a diffable registration event.
- `schema_hash = SHA-256(MessagePack(schema))` (32 bytes, fixed width).
- `implementation_hash` is 32 bytes, fixed width.
- `test_vectors_hash = SHA-256(MessagePack(test_vectors))` (32 bytes).
- `cost_hash = SHA-256(MessagePack(cost))` (32 bytes), or `SHA-256(0x00)` (32 bytes) if absent. The sentinel preserves fixed width.
- `catalog_hash = SHA-256(MessagePack(message_catalog))` (32 bytes, fixed width). `message_catalog` is the ordered `Vec<MessageTemplate>` defined above; MessagePack serialization of an empty vector produces a 1-byte value (`0x90`) so `catalog_hash` is always well-defined. Committing the catalog into the V3 preimage binds every operator-controlled string field at registration under the signature; the catalog is NOT covered by `schema_hash`, so a separate `catalog_hash` is required.
- `registered_at_be` is `registered_at` encoded as an 8-byte big-endian unsigned integer.
- `key_state_head` is the operator's own, 32 bytes, fixed width: the §9.5.1 preimage digest of the latest state-carrying event of the operator's key-event log at or before the moment it signs (`09-security-model.md` §9.7.1, log-anchored row). It names the position at which a verifier reads whether the signing key held the operator's `#active` as `Current`, so a later rotation of the operator's `#active` does not change the verdict (ADR-066 decision 33).

**The MessagePack form of each hashed term.** `MessagePack(x)` above is this one encoding, so an implementation without any particular MessagePack library computes the same bytes:

- Each struct a hash term covers is a MessagePack array of its fields in the order this section lists them: `MessageTemplate` is `[key, template]`; `TestVector` is `[input, expected_output, description]`; `OutletCost` is `[amount, currency, payee, cost_formula]`; `schema` is `[input, output, aggregate]`. An absent `cost_formula` and an absent `aggregate` are nil (`0xc0`). A list is an array.
- An array header, a map header, an unsigned integer, and a string each take their shortest MessagePack form: fixarray, array 16 or array 32; fixmap, map 16 or map 32; positive fixint, uint 8, uint 16, uint 32 or uint 64; fixstr, str 8, str 16 or str 32. A negative integer takes the shortest of negative fixint, int 8, int 16, int 32 and int 64.
- `amount` is an unsigned integer in that shortest form; `currency` is `bin 8` holding the 4-byte NUL-padded code (`c4 04` and the 4 bytes, `19-economic-governance.md` §19.15.1); `payee`, `operator_did` and each `declared_capabilities` entry are strings.
- A JSON value inside `schema` and `test_vectors` encodes thus: an object is a map whose keys are in ascending order of their UTF-8 bytes; an array is an array; a string is a string; `true` is `0xc3`, `false` is `0xc2`, and `null` is `0xc0`. A JSON number is first read as a value: a literal with no fraction and no exponent is the integer it denotes, and any other literal, and an integer literal outside −2^63 to 2^64 − 1, is the IEEE 754 double nearest it. A number whose value is an integer in −2^63 to 2^64 − 1 then encodes as a MessagePack integer in its shortest form, `-0` encodes as `0`, and every other number encodes as float 64 (`0xcb` and 8 bytes big-endian), never float 32.
- The number rule gives these bytes, which the catalog-and-schema hash fixture of `25-test-vectors.md` §25.24 carries: `1` → `01`; `1.0` → `01`; `1e2` → `64`; `-0` → `00`; `0.5` → `cb 3fe0000000000000`; 2^64 − 1 → `cf ffffffffffffffff`; −2^63 → `d3 8000000000000000`; 2^64 written as an integer literal → `cb 43f0000000000000`; `9007199254740993.5`, a fraction literal above 2^53 whose nearest double is the integer 9007199254740994, → `cf 0020000000000002`.

**The string form of `OutletKind`.** Every JSON or MessagePack form that writes an `OutletKind` as a string writes its variant name, `"Query"` or `"Action"`, the form §5.13.3 "Governance state" gives a policy's enum values: a registration's `kind`, a policy rule's `kinds`, and an invocation caveat's `origin_kind` (`07-trust-validation-and-capabilities.md` §7.3.8). A decoder refuses any other spelling. The V3 preimage and the header carry `kind` as `kind_byte` instead.

**Header and V3.** An `OutletRegistrationHeader` carries every term of the preimage except `context_term`, each hash already computed, with `cost` as the bytes `cost_hash` hashes, so a receiver computes the V3 digest from the header and its own context term. The header's positional `rmp_serde` array is `[outlet_id, kind_byte, reads_context, declared_capabilities, name, description_hash, operator_did, schema_hash, implementation_hash, test_vectors_hash, cost, catalog_hash, registered_at, key_state_head, signature_digest]`, with `kind_byte` and `reads_context` unsigned integers, `declared_capabilities` an array of strings that the header carries whole so a receiver can match it against the policy (ADR-066 decision 35), each hash, `key_state_head` and `signature_digest` a 32-byte binary, `cost` a binary or nil, and `registered_at` an unsigned integer; `cost` is at most `MAX_OUTLET_COST_BYTES` (`09-security-model.md` §9.18.A). The V3 domain replaces V2 because the preimage gained `reads_context_byte` (ADR-066 decisions 31 and 35), `capabilities_hash` (ADR-066 decision 35), and `key_state_head` (ADR-066 decision 33), and no signature under the V2 domain verifies under V3. The signature is log-anchored evidence (`09-security-model.md` §9.7.1). `reads_context` defaults to `0x0F` when absent, so an outlet that omits the field is invoked with read access to every area and matches every rule whose `reads_any` is nonzero, the fail-safe reading for a vote; an SDK surfaces it, and `declared_capabilities`, as required fields. An executor that reads an area of context content its `reads_context` omits gets `OutletErrorClass::Protocol` with slug `protocol.context-read-violation`, and one that exercises through its handle a capability that no entry of its `declared_capabilities` covers gets `OutletErrorClass::Protocol` with slug `protocol.capability-not-declared`; each is recorded as the misdeclaration signal of §5.4.2 records a `QueryViolation`.

The versioned domain suffix (`V2`, and now `V3`), the `kind_byte` inclusion, the mandatory length prefixes on every variable-length field, and the explicit `description_hash` + `catalog_hash` terms together constitute the break from the pre-rename `SCP-TOOL-REGISTRATION-V1` domain; pre-migration signatures are not honored. The length-prefix requirement closes the "split-shift" preimage-collision class that the unprefixed pre-rename concatenation admitted (where a suffix of `outlet_id` could be reinterpreted as a prefix of `name`).

### 5.4.2 Outlet Classification (Query vs Action)

Outlets declare their semantic class at registration time. Classification is structural, not advisory — the runtime enforces it. It is the basis of the capability split (§5.3.1): a Query outlet is invoked under the `outlet:query` / `outlet_query` capability family; an Action outlet under `outlet:call` / `outlet_call`.

**`OutletKind::Query`** — read-only, idempotent, cacheable in principle.

- **Structural floor at registration.** `cost == None || cost.amount == 0`. A Query outlet MUST NOT declare a positive per-invocation cost, and `cost.cost_formula` MUST be absent (a dynamic pricing formula on an idempotent read is not coherent). Declaring a positive cost or a pricing formula at registration is a validation failure (`OutletErrorClass::Protocol::QueryCostViolation`). Registrations that fail this check are rejected before they reach the event log.
- **ReadOnlyInvocation guard at invocation.** The runtime invokes Query outlets through a `ReadOnlyInvocation` handle that denies writes to context state (messages, roles, registry, event log, governance, economic ledgers). Any attempt by an executor to mutate through this handle returns `OutletErrorClass::Protocol::QueryViolation`.
- **Cacheability.** Query outlets are semantically cacheable (idempotent, invoker-independent result for fixed `(outlet_id, input, implementation_hash)`). A protocol-level shared cache is **deferred** (§5.4.3); every Query invocation currently executes live. The semantic property is stable — a future cache will not change what Query outlets are, only how the runtime exploits their properties.
- **Query-with-declared-cost is forbidden.** An outlet registered with cost amount `> 0` MUST be `Action`. Operators who want a paid read-only interface (e.g., a metered data lookup) declare it as `Action`. The protocol contract is: a Query invocation is never billed.
- **UCAN stem.** `outlet_query:{outlet_id}` or `outlet_query:*` (see §5.4.2.1 for parser semantics).
- **Chain depth (§6.2).** Query cross-context calls use the full `ContextParams::max_chain_depth` budget (default 8, range [1, 255]).

**`OutletKind::Action`** — may mutate, never cached.

- No structural cost floor; Action outlets may declare any cost.
- No ReadOnlyInvocation guard; Action executors may mutate context state through SDK-provided handles subject to role and capability checks.
- Never cached. Each invocation runs fresh.
- **UCAN stem.** `outlet_call:{outlet_id}` or `outlet_call:*` (see §5.4.2.1 for parser semantics).
- **Chain depth.** Action cross-context calls use `max(1, max_chain_depth / 2)` as their budget. Default 4 when `max_chain_depth` is default 8.

**Default.** `OutletKind::Action` is the default when `kind` is absent in an otherwise-valid registration (fail-safe). SDKs SHOULD surface `kind` as a required field in application APIs even though the wire format tolerates absence.

**Chain amplification rule (§6.2).** A Query outlet invocation MUST NOT transitively invoke any Action outlet through cross-context hops. The reverse is permitted — an Action invocation MAY transitively invoke Query outlets. The runtime enforces this at the cross-context consent gate: on every hop, the runtime checks `hop.kind` against the originating request's `kind` and rejects Query→Action amplification with `OutletErrorClass::Authorization::AmplificationViolation`. This prevents a "free" read from being laundered into a paid write.

**Misdeclaration signal.** Any invocation that trips `QueryViolation` at runtime (an executor attempted a write inside a ReadOnlyInvocation) is recorded as an operator-attributable signal: the `OutletVerified` event for that outlet carries `integrity_ok: false` with reason `query_misdeclaration`, and participation records (§7.3.2) attribute the failure to the outlet's `operator_did`.

#### 5.4.2.1 UCAN Capability Stem Parser

The two stems `outlet_query:` and `outlet_call:` are parsed with a fixed two-step algorithm:

1. **Literal prefix match.** The parser accepts only the literal byte sequences `outlet_query:` or `outlet_call:` (case-sensitive, UTF-8) as a stem. A string that begins with one of them is an outlet capability string and goes to step 2, where a suffix that is neither `*` nor a valid outlet_id is a `Capability::new` parse failure, so a concatenation such as `outlet_query:call:foo` fails there. A string that begins with neither stem is not an outlet capability: `Capability::new` reads it under the other capability forms this spec defines (§5.3.1, §5.3.1.1) or refuses it under their rules, and it MUST NOT be admitted as either stem or grant any outlet invocation. An uppercase stem (`OUTLET_QUERY:x`), an abbreviation (`outlet_q:x`) and a stem without its colon (`outlet_query`) are examples. The last paragraph of this section defines two exceptions that begin with neither stem: the display aliases `outlet:query:` and `outlet:call:`, which round-trip through `Capability::new` to the outlet capability they display, and the pre-rename `tool:invoke:`, `tool_invoke:`, `tool:register` and `tool:interface` strings and the deleted `outlet:invoke:` and `outlet_invoke:` stems, which are a parse failure. The colon is part of the stem, not a separator.
2. **Opaque suffix with outlet_id validation.** Everything after the prefix is the suffix. The suffix is either `*` (wildcard, matching `Capability::OutletQueryAll` / `OutletCallAll`) or a single outlet_id matching the regex `^[a-z0-9_-]{1,128}$`. No further `:` characters appear in a valid suffix; a colon in the suffix fails parsing (this blocks the `outlet_query:call:foo` parser-differential where a naive split-on-colon implementation would accept it).

Bridge and SDK parsers MUST apply this algorithm identically. The single canonical parser is `Capability::new` (`crates/scp-protocol/src/context/roles.rs`); every bridge routes through it.

The underscore in the wire form is deliberate: UCAN resource strings historically use `-` or `_` to disambiguate prefix from suffix, and `outlet:query:` (two colons) would require three-way parsing that invites prefix-vs-suffix ambiguity. The SDK-facing display form `outlet:query:{id}` / `outlet:call:{id}` is a pretty-print alias; it round-trips through `Capability::new` and `Capability::to_string` but is not the wire form. Pre-rename `tool:invoke:` / `tool_invoke:` / `tool:register` / `tool:interface` strings are hard-rejected (SCP-OUT-014): the parser returns a parse failure rather than mapping them onto any outlet capability. The deleted `outlet:invoke:` and `outlet_invoke:` stems, which named one capability for both outlet kinds before the `outlet_query:` / `outlet_call:` split, are refused the same way: `Capability::new` returns a parse failure for any string that begins with either stem, before it tries any other capability form, so such a string neither grants an outlet invocation nor becomes a custom capability.

### 5.4.3 Query Result Cache (Deferred)

A shared operator-signed node-hosted Query result cache was drafted during the outlet redesign but pulled from initial scope before merge. Concrete design questions blocked it — node-side authentication and authorization boundaries for cache reads (the cache must be membership-gated but nodes are not membership-aware); interaction with per-member pseudonym routing (§9.10.4), which prevents the node from grouping hits on a single routing ID without leaking subscribership; and the billing semantics of a paid Query operator serving an unbounded cached audience. Until the cache ships, §5.4.2 marks Query as "cacheable" as a semantic property of the kind, not as a claim that a cache exists; every Query invocation executes live. Implementations MUST NOT silently add a cache layer — a cache-like optimization that is not specified here is a protocol divergence, because it changes what the outlet-invocation event records and what the operator signs for.

### 5.4.4 Outlet Error Taxonomy

Every outlet failure — at registration, authorization, input validation, execution, output validation, billing, transport, or governance — surfaces as a single typed envelope, the `OutletError`. The taxonomy is deliberately **compact**: a small, fixed set of numeric codes carries the machine-actionable class of failure, and a dot-separated **slug** carries the fine-grained distinction. New failure conditions are minted as new slugs under an existing code, not as new codes. This keeps the code space bounded and stable across protocol rounds while still letting operators and SDKs disambiguate to the exact condition.

> **Provenance note.** This section documents the error registry the reference implementation ships in `crates/scp-protocol/src/context/outlets/error_codes.rs` and the envelope in `outlets/errors.rs`. It was authored to describe the shipped behavior faithfully; where §5.4.2 already names conditions (`query-cost-violation`, `query-violation`, `amplification-violation`), those names are the Protocol/Authorization-class slugs defined here.

**Error classes.** Every `OutletError` carries exactly one of **eight** root classes (`OutletErrorClass`). The class is the coarse routing key; SDKs render it as a sealed type (Python subclass tree, TypeScript tagged union, Swift `enum`, Kotlin sealed class). On the wire the class is the lowercase variant name (`"protocol"`, `"authorization"`, …). Each class owns a contiguous decimal code sub-range inside the `SCP-OUTLET-6100..6199` block:

| Class | Code range | Meaning |
|-------|-----------|---------|
| `Protocol` | `6100..6109` | Registration, validation, classification, session-lifecycle violations. |
| `Authorization` | `6110..6119` | UCAN / caveat / capability / attenuation / amplification denials. |
| `Input` | `6120..6129` | Input schema, size, type, range violations. |
| `Execution` | `6130..6139` | Handler panic, timeout, non-determinism, credit/stream exhaustion, cancel-ack timeout. |
| `Output` | `6140..6149` | Output schema, size, serialization violations. |
| `Economic` | `6150..6159` | Budget, insufficient funds, adapter failure, pricing, escrow overflow. |
| `Transport` | `6160..6169` | Node unavailable, cross-context bridge failure, rate limiting, concurrency caps. |
| `Governance` | `6170..6179` | Deregistration, suspension, ceiling exceeded, active consequence. |

**The compact code registry.** Only seventeen codes are allocated across the `6100..6199` sub-block — the design target is "compact," roughly one to two codes per class. Every allocated code has a class, a canonical **default slug**, and a default retry policy:

| Code | Class | Default slug | Default retry |
|------|-------|--------------|---------------|
| `SCP-OUTLET-6100` | `Protocol` | `protocol.violation` | Never |
| `SCP-OUTLET-6101` | `Protocol` | `protocol.session-id-conflict` | Never |
| `SCP-OUTLET-6110` | `Authorization` | `authorization.denied` | Never |
| `SCP-OUTLET-6114` | `Authorization` | `attenuation.mask-width-violation` | Never |
| `SCP-OUTLET-6115` | `Authorization` | `authorization.salt-rotation-unjustified` | Never |
| `SCP-OUTLET-6120` | `Input` | `input.schema-violation` | Never |
| `SCP-OUTLET-6130` | `Execution` | `execution.handler-panic` | Never |
| `SCP-OUTLET-6131` | `Execution` | `execution.credit-exhausted` | Immediate |
| `SCP-OUTLET-6132` | `Execution` | `execution.stream-cap-exhausted` | Backoff 1s..30s |
| `SCP-OUTLET-6133` | `Execution` | `execution.credit-stall` | Backoff 1s..30s |
| `SCP-OUTLET-6134` | `Execution` | `execution.stream-idle-reclaimed` | Never |
| `SCP-OUTLET-6135` | `Execution` | `execution.cancel-ack-timeout` | Never |
| `SCP-OUTLET-6136` | `Execution` | `execution.stream-max-duration-reclaimed` | Never |
| `SCP-OUTLET-6140` | `Output` | `output.schema-violation` | Never |
| `SCP-OUTLET-6150` | `Economic` | `economic.insufficient-funds` | Never |
| `SCP-OUTLET-6160` | `Transport` | `transport.relay-unavailable` | Backoff 1s..30s |
| `SCP-OUTLET-6170` | `Governance` | `governance.outlet-deregistered` | Never |

Every other code in `6100..6199` — the intra-class gaps (`6111`, `6137`, …) and the reserved tail `6180..6199` — is **unallocated**. The registry lookups (`error_code_to_class`, `error_code_to_default_slug`, `error_code_to_retry_policy`) return "none" for any unallocated or out-of-sub-block code. Reserving the gaps lets future conditions that genuinely need a distinct *code* (rather than a new slug under an existing code) take a stable number without renumbering.

**Slugs.** The slug is the fine-grained condition name. It MUST match the regex `^[a-z][a-z0-9-]{0,63}(\.[a-z][a-z0-9-]{0,63})*$` — lowercase ASCII, dot-separated, each segment 1–64 characters and starting with a letter. Multi-segment slugs are normal (`transport.concurrent-streams-per-invoker`, `attenuation.mask-width-violation`). A slug's leading segment is normally the lowercased class name (`authorization.*` under `Authorization`, `execution.*` under `Execution`), so a slug maps deterministically back to its class via `slug_to_class`. Multiple slugs share one code: e.g. `SCP-OUTLET-6110` covers `authorization.denied`, `authorization.expired`, `authorization.revoked`, `authorization.missing`, `authorization.attenuation-violation`, and the caveat-enforcement slugs (`authorization.mint-limit-exceeded`, `authorization.time-box-violation`, `authorization.rate-exceeded`, `authorization.cumulative-exceeded`, `authorization.adapter-not-allowed`), while the distinct attenuation-invariant failures (`attenuation.*`) get their own code `SCP-OUTLET-6114` so operators can filter them apart from the catch-all denial. Code `SCP-OUTLET-6120` (Input) similarly carries the SDK-level range-validation slug `input.invalid-grant` alongside its default `input.schema-violation`: the SDK `Credit` newtype factory raises it (surfaced as the `InvalidGrant` error) when a caller-supplied credit grant is zero or exceeds the `u32` range, rejected before the grant is signed. It rides an existing code as a new slug — not a new numeric code — and carries the **Input** class, mirroring the §5.4.5 precedent where an out-of-bound caller-supplied `estimated_chunk_count` surfaces as `input.estimate-exceeds-bound` (Input): a bad caller-supplied numeric scalar is an input range violation, not a Protocol-shape or Authorization failure.

**Cross-class slug (exception).** `protocol.interface-spam-cost` carries a `protocol.` prefix but maps to the **`Economic`** class (code `SCP-OUTLET-6150`): the failure is an economic one (the §6.2.0.1 quadratic anti-spam fee was insufficient), but the *rule* that sets the fee lives at the protocol layer, so the slug keeps the rule's home for searchability while the class records the true semantics. It is the single slug whose leading segment does not equal its class name.

**Query-oracle collapse (`authorization.denied`).** Code `SCP-OUTLET-6110` with slug `authorization.denied` is the deliberate collapse target for the query-oracle protection. A caller that lacks the disambiguating capability stem on a target outlet receives exactly this `(code, slug)` pair regardless of whether the outlet is registered, deregistered, or has never existed — the error is identical across all three, so a probing caller cannot use error variation to enumerate which outlets exist. Only a caller holding the requisite stems ever sees a differentiated slug (e.g. `authorization.attenuation-violation`). The *code* stays `SCP-OUTLET-6110` in every case; only the slug varies, and only for callers already authorized to see the distinction.

**Cross-context wrapping.** When an outlet error returns across a cross-context invocation (§6.2.4), the caller's running context wraps it before the caller sees it. Wrapping keeps the code: the wrapped error carries the code, slug, class, retry policy and detail of the error it wraps, so the outermost caller sees the code the innermost outlet raised, never a code a gateway remapped. Wrapping prepends one `ContextHop` to the source chain (tag 8): its `context_id` is the caller's own context, its `wrapped_code` is the code the caller received, and its `hop_index` is `0`. Every hop already on the chain moves one slot outward. A hop's `hop_index` is its slot in the chain: slot `0` is the outermost caller's own context, and the chain reads from the outermost caller inward. A chain holds at most `16` hops, each hop's `hop_index` equals its slot, and each `wrapped_code` is an `SCP-OUTLET-61NN` code in `6100..6199`; a returned chain that breaks any of these rules is treated as the collapse below treats a caller holding neither stem. Slot `0` carries the caller's raw context id. Every other hop whose context the receiving caller is not a member of carries `HMAC-SHA-256(hop_salt, raw_context_id)` in place of the raw id, where `hop_salt` is the 32-byte salt of the interface between the two contexts, established at interface acceptance (§6.2.0.1), so two interfaces give the same context two unrelated pseudonyms; a hop whose context the receiving caller is a member of carries the raw id. Before it prepends, the caller's context applies the query-oracle collapse above to its own view of the hop target, the outlet it invoked: a caller holding neither `outlet_query:{id}` nor `outlet_call:{id}` on that outlet receives `SCP-OUTLET-6110` `authorization.denied` with no detail whatever the cause, including every refusal the target returns before it admits the call (an unknown or deregistered outlet, a missing proof, a proof that does not cover the outlet's stem), so each such refusal is the same error with no outlet id, no DID and no validator text, and the chain the hop target returned is dropped, because its entries would name the original code; a caller holding exactly one of the two stems receives `authorization.denied` in place of `amplification-violation`, which only a caller holding both stems may see. A caller that invoked an ungated outlet (§6.2.4, "`ucan_proof_id` nullability") holds the stem of the outlet's kind through the accepted interface, which is the target's grant to invoke that outlet. A target whose outlet fails at Commit ends the saga `Aborted`: nothing was recorded on either side, and the caller receives the wrapped outlet error in place of an `SCP-SAGA` code.

**Retry guidance.** Every envelope carries a `RetryPolicy` (`Never`, `Immediate`, `After{delay}`, `WithBackoff{min,max}`) so a caller can decide to retry without re-classifying the error. Deterministic rejections (Protocol, Authorization, Input, Output, Economic, Governance, and broken-handler Execution faults) default to `Never` — retrying the same request reproduces the error. Idempotent credit exhaustion (`SCP-OUTLET-6131`, shared with the receiver-side `execution.stream-gap` cancel-and-rerun mitigation) defaults to `Immediate` (the framework refreshes credits / the caller reruns). Back-pressure conditions — the node-level concurrent-pump ceiling (`SCP-OUTLET-6132`), credit-stall (`SCP-OUTLET-6133`), and transport faults (`SCP-OUTLET-6160`) — default to `WithBackoff` over `1s..30s`. The node-level ceiling rejection carries its own code (not `SCP-OUTLET-6131`) precisely so the retry policy — keyed on the code — is `WithBackoff` rather than the credit band's `Immediate`: retrying immediately against a saturated node just re-fails. Receivers MAY override the default from contextual signals (e.g. a `transport.rate-limited` envelope carrying a `retry_after_secs` hint).

**Envelope wire form.** The `OutletError` serializes as a `MessagePack` map with numeric field tags: `1` code, `2` slug, `3` class, `4` message, `5` retry, `6` typed per-class detail, `8` cross-context source-chain, `11` `pad_nonce`, `12` `registration_event_id`. Tags `7`, `9`, `10` are reserved; tags `13+` are reserved for future extension. Any unknown tag (`7`/`9`/`10`/`13+`) is preserved verbatim and round-trips byte-identical, so an old SDK never drops a field a newer emitter added. The `detail` (tag 6) is a typed shape selected by the class (each class declares its expected detail shape; a class with no detail omits the tag, and a shape mismatch is rejected at construction). The `message` (tag 4) is `HMAC-SHA-256(outlet_message_key, catalog_key)[..32]` — the on-wire message is opaque to non-members, who cannot reverse it; members look up the registered `message_catalog` under the `registration_event_id` (tag 12) to recover the human-readable template. `pad_nonce` (tag 11) is a fresh per-envelope CSPRNG nonce that keys the pseudonymization of the cross-context hop trail; both `pad_nonce` and `registration_event_id` are emitted **unconditionally** (never omitted) so their presence cannot itself act as a side-channel oracle.

### 5.4.5 Progressive Output (Streaming)

This section specifies the **streaming** delivery mode (§6.2.5, ADR-061). Streaming and unary are **distinct** invocation modes with distinct committed integrity artifacts: a unary invocation commits `output_hash`, a streaming invocation commits `stream_manifest_hash` — a unary call is **not** modeled as a degenerate one-chunk stream (ADR-061 supersedes that framing). The wire types below carry a streamed result.

**Wire types.**

```
OutletStreamOpen {
  request_id:             [u8; 16],      // per-stream UUIDv7; monotonic time-sortable
  outlet_id:              String,
  input:                  Value,          // MessagePack value matching input_schema
  invoker_did:            Identifier,
  ucan:                   Vec<u8>,        // UCAN JWT bytes; checked ONCE at open
  caveats_binding:        [u8; 32],       // SHA-256 over (ucan_cid, request_id, invoker_did,
                                          // estimated_chunk_count, caveats); see
                                          // "caveats_binding preimage" below
  chain_depth:            u8,              // inherited from opening call on cross-context hops;
                                          // matches §24.4 width [0, 255] and ADR-043
  credit_window:          u32,            // initial credit; see backpressure below
  estimated_chunk_count:  u32,            // invoker-declared upper bound on billable (Data)
                                          // chunks; used for escrow-at-open computation.
                                          // Coerced from caveats as
                                          //   caveats.max_calls
                                          //     .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
                                          //     .unwrap_or(u32::MAX)
                                          // when the invoker does not declare an explicit value.
                                          // MUST satisfy estimated_chunk_count <=
                                          //   min(credit_window, caveats.max_calls.unwrap_or(u32::MAX))
                                          // on Action outlets; otherwise the open is rejected
                                          // with OutletErrorClass::Input::EstimateExceedsBound.
                                          // For Query outlets and zero-cost Action outlets
                                          // the value is advisory (escrow = 0 regardless).
  session_id:             Option<String>, // optional stateful-session binding; when present the
                                          // open MUST reference a non-expired session owned by
                                          // this caller with a compatible origin_kind and the
                                          // session-pinned caveats_binding (§6.2.1).
  timeout_ms:             u32,             // absolute stream timeout; 0 = use context default
                                          //   (ContextParams::stream_max_duration_secs; §5.4.5
                                          //   "Universal seal-phase reclamation"). Effective cap
                                          //   = min(timeout_ms, stream_max_duration_secs * 1000)
                                          //   when != 0 (both compared in ms).
}

OutletStreamChunk {
  request_id:  [u8; 16],
  sequence:    u64,              // strictly monotonic per request_id, starting at 0
  payload:     ChunkPayload,
  sig:         ScpSignature, // operator's signature; preimage below
}

ChunkPayload {
  // Tagged union. The discriminator field is named `@type` (with a leading `@`) so that
  // under RFC 8785 JCS sort order it lexicographically precedes every lowercase-letter
  // key used by the variant bodies — ASCII `@` (0x40) sorts before `a`..`z` (0x61..0x7A).
  // Result: the canonical-hashed serialization of every variant has `"@type"` as its
  // first key, and the variant is unambiguously classified before any body field is read.
  // (The earlier draft used `"type"`, which under JCS sorts AFTER `aggregate`, `code`,
  // `execution_time_ms`, `message`, `note`, `pct`, `provenance`, and `terminal` — i.e.,
  // last in every variant — defeating the "classify first" property.)
  { "@type": "data",     "value": Value },                          // matches output_schema
  { "@type": "progress", "pct": u16, "note": Option<String> },      // pct in [0, 10000] bp
  { "@type": "end",      "aggregate": Value, "provenance": Provenance,
                         "execution_time_ms": u64 },                 // matches aggregate_schema
                                                                     // or defaults to last Data
  { "@type": "error",    "code": String, "message": String,
                         "terminal": bool },                         // terminal=true closes
}

OutletStreamCredit {
  request_id:    [u8; 16],
  grant:         u32,                     // additional chunks the executor may send
  monotonic_seq: u64,                     // per-(request_id) monotonic grant counter,
                                          // starting at 0. Duplicates and regressions
                                          // are rejected as CreditReplay (§5.4.5).
  sig:           ScpSignature,        // invoker's signature; preimage below
}
```

**`caveats_binding` preimage.** The binding commits the stream open to the exact set of caveats the UCAN was narrowed to at check time **and** pins the open to this specific stream instance so a binding computed for one open cannot be replayed into another:

```
caveats_binding = SHA-256(
  "SCP-OUTLET-CAVEAT-BIND-V1:"
  || len_be32(ucan_cid)                 // 4-byte big-endian length
  || ucan_cid                            // CID of the opening UCAN (bytes)
  || request_id                          // 16 bytes, the stream's request_id (fixed width)
  || len_be32(invoker_did)               // 4-byte big-endian length
  || invoker_did                         // the invoker's identifier (09-security-model.md §9.5.2)
  || estimated_chunk_count_be            // 4 bytes, big-endian, from OutletStreamOpen
  || len_be32(canonical_jcs_of_caveats)  // 4-byte big-endian length of the JCS bytes
  || canonical_jcs(effective_caveats)    // narrowed InvocationCaveats, incl. origin_kind
)
```

where `effective_caveats` is the `InvocationCaveats` record (§7.3.8) after all delegation-chain narrowing has been applied, and `canonical_jcs_of_caveats = canonical_jcs(effective_caveats)` (the same bytes consumed as the final field). The final variable-length `canonical_jcs(effective_caveats)` term is length-prefixed per §9.5.1's uniform construction rule — without the prefix, a preimage-collision class exists where a carefully chosen suffix of one caveat-set's JCS bytes could be reinterpreted as the prefix of the following field if a later extension of the preimage added one. The binding commits to (a) the exact token (`ucan_cid`), (b) this stream instance (`request_id`), (c) the invoker identity (`invoker_did`), (d) the invoker-declared billable-chunk ceiling (`estimated_chunk_count`), and (e) the narrowed caveats. `origin_kind` (§7.3.8) is covered automatically via the `canonical_jcs(effective_caveats)` term. A later `OutletStreamOpen` received with the same `request_id` and a different `caveats_binding` is rejected as `OutletErrorClass::Authorization::AttenuationViolation`; the runtime pins `(request_id → caveats_binding)` at first open for the TTL of the stream (see "Binding-pinning invariant" below). The `SCP-OUTLET-CAVEAT-BIND-V1:` separator is registered in §9.18.2. This preimage is the first to ship — no prior `V` numbering existed outside drafts.

**`effective_caveats` MUST be the VALIDATED-NARROWED set, not an unverified leaf assertion (conformance clarification).** The `effective_caveats` bound into `caveats_binding` at outlet-stream open are NOT the leaf token's `nb` field taken at face value. Before computing (and pinning) the binding, the receiver MUST resolve the caveats from the presented proof chain's leaf token `nb` field (§7.3.8 — the canonical wire location for invocation caveats) and run the §7.3.8 delegation-chain checks over the presented chain: **Step 7b** (per-edge caveat `narrow()` — every child's caveat set is no looser than its parent's, rejecting any widening) **and Step 11b** (time-box — `valid_from` / `valid_until` / `hours_of_day` / `days_of_week` evaluated against the current clock). Only the set that survives Step 7b narrowing (and is gated by Step 11b) is admissible as `effective_caveats`. A receiver that binds the raw leaf `nb` without running 7b/11b over the chain would pin — and then enforce, via the per-chunk `caveats_binding` and the `min(credit_window, max_calls)` cumulative billing ceiling — a caveat set the delegation chain never actually authorized. Equivalently: the leaf `nb` is the invoker's *claim*; `effective_caveats` is what the chain *grants*. §7.3.8 already mandates 7b/11b at every UCAN validation (this is a conformance clarification, not a new requirement); this clause states that the outlet-stream-open caveats_binding consumes the post-validation narrowed result so the binding — and every downstream cumulative-ceiling and per-chunk enforcement that depends on it — is grounded in validated authority rather than an unverified assertion.

**JCS `Option` serialization rule (cross-SDK byte-for-byte match).** Absent `Option`-typed fields in `effective_caveats` — `amount_max_per_call`, `amount_max_cumulative`, `valid_from`, `valid_until`, `hours_of_day`, `days_of_week`, `max_calls`, `rate_window`, `input_schema`, `allowed_adapters`, `allowed_target_dids`, `origin_kind` when absent — are **OMITTED** from the JCS encoding, NOT serialized as explicit `null`. Concretely, `canonical_jcs(effective_caveats)` applies standard serde-with-`skip_serializing_if = "Option::is_none"` semantics before running RFC 8785 canonicalization: a `None`-valued field produces no key-value pair in the JSON object, and RFC 8785's lexicographic sort then orders only the present keys. An SDK that serializes `None` as `"field_name": null` produces a distinct byte string and a distinct `caveats_binding` preimage, and the resulting stream-open is rejected. All four SDKs MUST use the omit-none convention. A cross-SDK conformance fixture covers this: a caveat set `{ amount_max_per_call: Some(100) }` produces the same 32-byte `caveats_binding` from Python (PyO3), TypeScript (napi-rs), Swift (UniFFI), and Kotlin (UniFFI) regardless of the other 11 fields' absence — verified by `cargo test -p scp-testing --test suite outlet_caveats_binding_conformance::`.

**Binding-pinning invariant.** At first `OutletStreamOpen`, the receiver records `(request_id → {context_id, outlet_id, caveats_binding, stream_epoch, invoker_pk, credit_counter, monotonic_seq_cursor})` in its stream table for the lifetime of the stream (bounded by `timeout_ms`, `stream_credit_stall_secs`, or terminal chunk arrival, whichever fires first). `stream_epoch` is the hosting context's context epoch (§5.13.3) captured at `OutletStreamOpen` acceptance and is the value committed into the `SCP-OUTLET-CREDIT-V1:` grant preimage — pinning it in the stream table lets the executor reject credit grants whose preimage epoch does not match the stream's accept-time epoch even if `request_id` and `caveats_binding` are colliding across a binding-eviction race. Any subsequent `OutletStreamOpen` carrying the same `request_id` but a different `caveats_binding` is rejected as `AttenuationViolation`. This closes the "two opens with the same request_id under different caveats" attack without relying on undetectable later-chunk inspection. The per-stream `CreditCounterStore` entry shares the pinning record's lifetime — the credit counter and `monotonic_seq_cursor` are stored alongside the pinned `caveats_binding` so a single eviction signal (stream terminated, timeout fired, credit-stall cancel) clears both at once. Once the stream terminates, the receiver MAY evict the pinning record and associated credit state; a fresh `request_id` is required for a new stream.

**Per-context concurrent-stream bounds.** Each context enforces three independent ceilings on inbound streams, enforced at `OutletStreamOpen` acceptance:

| Parameter | Default | Range | Mechanism |
|-----------|---------|-------|-----------|
| `max_concurrent_inbound_streams_per_invoker` | 8 | [1, 1024] | Maximum number of streams the *immediate-previous-hop* invoker may have open concurrently against any outlet in the context. Breach rejects the open with `OutletErrorClass::Transport::RateLimited` slug `transport.concurrent-streams-per-invoker`. |
| `max_concurrent_inbound_streams_per_origin_invoker` | 16 | [1, 1024] | Maximum number of streams the *outermost caller in the delegation chain* may have open concurrently against any outlet this operator hosts (tracked at operator scope, not per-context, so a caller cannot fan out across a cluster of interfaces hosted by the same operator to bypass the per-context limit). The outermost caller is the `iss` of the root UCAN in the delegation chain presented at open. Breach rejects with `OutletErrorClass::Transport::RateLimited` slug `transport.concurrent-streams-per-origin-invoker`. |
| `max_concurrent_inbound_streams_per_outlet` | 128 | [1, 1024] | Maximum number of streams open concurrently against a single outlet (across all invokers). Breach rejects the open with `OutletErrorClass::Transport::RateLimited` slug `transport.concurrent-streams-per-outlet`. |

All three are `ContextParams` fields, registered in §9.18.B. The immediate-invoker ceiling bounds the DoS surface a single neighbor can mount against a single context. The origin-invoker ceiling is tracked by the operator across every interface it hosts and bounds fan-out from a single origin regardless of delegation-chain rewriting: a caller who narrows a UCAN through N intermediate agents cannot open `N × per_invoker` streams against one operator because the operator groups concurrent streams by the outermost `iss`. The outlet ceiling bounds total fan-in to any one outlet regardless of how many invokers participate. A rejected open does NOT advance `credit_window` or allocate escrow — the acceptance check runs before any stream-table insertion.

**Concurrent-stream counter increment ordering.** The operator's concurrent-stream counter for each of the three ceilings is incremented ATOMICALLY AFTER the full UCAN delegation chain validation completes successfully (§7.2.1 steps 1 through 11) AND after the cap check itself confirms headroom — NOT speculatively at the start of `OutletStreamOpen` processing. Counter increment ordering is:

1. Parse `OutletStreamOpen`; extract `invoker_did`, outermost `iss` (for the per-origin-invoker counter), outlet_id.
2. Run the full UCAN validation pipeline (steps 1-11) to completion. A failing validation returns the corresponding `OutletErrorClass::Authorization::*` and does NOT touch any counter.
3. Run the three cap comparisons in lexical order (per-invoker → per-origin-invoker → per-outlet). A breach at any tier returns the matching `Transport::RateLimited` slug and does NOT increment any counter. Partial increments across tiers are forbidden — a per-invoker success followed by a per-origin-invoker failure leaves all three counters unchanged.
4. On full success (validation + all three caps clear), atomically increment all three counters under a single critical section, insert the stream into the stream table, and begin serving.
5. On terminal chunk emission or cancel-ack, decrement all three counters atomically in the same critical section that evicts the stream-table entry.

This ordering closes the slot-burn DoS where a forged-`iss` open that fails UCAN validation would nonetheless have consumed a per-origin-invoker slot against the real identity named in `iss`. Validation is paid for by the operator (CPU); slot occupancy is paid for by the real `iss` holder. Increment-before-validate would let a low-cost forged-open starve a high-value caller's concurrent-slot budget. Increment-after-validate means the real caller only pays for opens that pass validation.

See also the cross-context outlet invocation modes (§6.2.5) and the cross-context outlet invocation saga (§6.2.4; ADR-061), which govern these parameters at cross-context acceptance.

**What a chunk costs.** Each chunk carries a 4,732-byte signature, so an executor that streams model output SHOULD put at least a few hundred milliseconds of output in one chunk instead of one token.

**Per-chunk operator signature.** Every `OutletStreamChunk.sig` is the operator's composite signature field (4,732 bytes, `09-security-model.md` §9.5) over

```
SHA-256(
  "SCP-OUTLET-CHUNK-SIG-V1:"
  || len_be32(context_id)             // 4-byte big-endian length
  || context_id                        // UTF-8 bytes of the hosting context's id
  || len_be32(outlet_id)               // 4-byte big-endian length
  || outlet_id                         // UTF-8 bytes of the outlet id
  || request_id                        // 16 bytes, fixed width
  || sequence_be                       // 8 bytes, big-endian
  || caveats_binding                   // 32 bytes, the stream's caveats_binding
  || SHA-256(canonical_jcs(payload))   // 32 bytes
)
```

Per-chunk signing closes the **equivocation** gap: without per-chunk signatures, an operator could stream one sequence of chunks to one member and a different sequence to another, then commit a `stream_manifest_hash` that covers only one of the streams. With per-chunk signatures, a mismatch between what a member received and what the committed manifest covers is cryptographically detectable by that member. Binding `context_id`, `outlet_id`, and `caveats_binding` into the preimage closes the cross-outlet and cross-stream replay surface: a chunk signed for outlet X in context A with caveats C cannot be presented as a valid chunk of a stream targeting outlet Y in context B or bearing a different caveat set, even if a `request_id` collision were contrived. The `SCP-OUTLET-CHUNK-SIG-V1:` separator is registered in §9.18.2. This preimage is the first to ship — no prior `V` numbering existed outside drafts.

**Chunk-signature replay resistance.** Replay resistance of the per-chunk signature rests on `request_id` (UUIDv7) uniqueness together with `caveats_binding` pinning — `stream_epoch` is deliberately NOT part of the `SCP-OUTLET-CHUNK-SIG-V1` preimage (unlike the `SCP-OUTLET-CREDIT-V1` grant preimage below, which does bind `stream_epoch`). Each stream carries a unique `request_id`, and `caveats_binding` — which commits `ucan_cid`, `request_id`, `invoker_did`, `estimated_chunk_count`, and the narrowed caveats — is bound into every chunk preimage; a chunk signature therefore cannot be replayed across streams or across caveat shapes, so the epoch is unnecessary in the chunk preimage and its omission is intentional (verified by the cryptographer review).

**Credit-based backpressure.** Each stream opens with `credit_window` chunks of headroom. The executor may emit up to that many Data/Progress chunks before it must wait for an `OutletStreamCredit` grant. End and Error are terminal and do NOT consume credit — an executor can always close a stream. The default window is `ContextParams::stream_window_default` (default 32). Consumers grant credit as they process chunks. A stream whose credit reaches zero and is not replenished within `stream_credit_stall_secs` (default 30) is cancelled with `OutletErrorClass::Execution::CreditStall`.

**Credit grant signature.** Every `OutletStreamCredit` MUST carry the invoker's composite signature in `sig`, over the preimage:

```
SHA-256(
  "SCP-OUTLET-CREDIT-V1:"
  || len_be32(context_id)         // 4-byte big-endian length
  || context_id                    // UTF-8 bytes of the hosting context's id
  || len_be32(outlet_id)           // 4-byte big-endian length
  || outlet_id                     // UTF-8 bytes of the outlet id
  || request_id                    // 16 bytes, fixed width
  || grant_be                      // 4 bytes, big-endian (u32 grant)
  || monotonic_seq_be              // 8 bytes, big-endian (u64 monotonic_seq)
  || stream_epoch_be               // 8 bytes, big-endian (u64 stream_epoch —
                                   //   the hosting context's context epoch
                                   //   captured at OutletStreamOpen acceptance
                                   //   (see the Binding-pinning invariant above);
                                   //   pinned in the stream record alongside
                                   //   caveats_binding at first open)
  || caveats_binding               // 32 bytes, the stream's caveats_binding
)
```

The executor's credit accounting admits a grant only if (a) the signature verifies under the invoker's public key recorded at stream open, (b) `context_id`, `outlet_id`, `stream_epoch`, and `caveats_binding` bound into the preimage match the pinned values for this `request_id` at first open, and (c) `monotonic_seq` strictly exceeds every previously accepted `monotonic_seq` for this `request_id`. Binding stream identity (`context_id`, `outlet_id`, `caveats_binding`, `stream_epoch`) into the signed preimage closes the cross-stream and cross-epoch replay surface: a grant signed for stream A in context X at epoch E cannot be replayed as a valid grant for stream B in context Y or for a different epoch even under contrived `request_id` collisions or binding-eviction races. Duplicates and regressions are rejected as `OutletErrorClass::Authorization::CreditReplay` and do NOT advance the credit counter. This closes the node-drop/inject DoS surface: a malicious node cannot forge grants to starve the executor, and cannot replay stale grants to bypass the invoker's intended flow control. The `SCP-OUTLET-CREDIT-V1:` separator is registered in §9.18.2.

**Credit-grant escrow top-up.** Each validly accepted `OutletStreamCredit` grant on an Action outlet with `cost.amount > 0` automatically tops up the stream's escrow by `cost.amount × grant`, computed via `checked_mul` — arithmetic overflow rejects the grant with `OutletErrorClass::Economic::EscrowOverflow` and does NOT advance the credit counter. If the invoker's available balance is below the top-up amount at the moment of grant acceptance, the grant is rejected with `OutletErrorClass::Economic::InsufficientFunds` and the credit counter does not advance. The operator only bills chunks emitted while covered by topped-up escrow; a grant that fails top-up does not authorize further billable chunks. For Query outlets and zero-cost outlets no top-up is performed.

**Ordering and gaps.** `sequence` values are strictly monotonic per `request_id`. A receiver that observes a gap (missing sequence) MUST cancel the stream with `OutletErrorClass::Execution::StreamGap` and SHOULD rerun. MLS has no primitive for per-message retransmit and adding one at the SCP layer would require reintroducing a per-recipient unicast channel that MLS deliberately eliminates — so the mitigation is cancel-and-rerun, not retry.

The **receiver** bound by this MUST is the invoker-side SDK framework — the `invoke()` `InvocationHandle` drain that consumes the chunk stream — mirroring the receiver-side revocation-recheck locus (see "Revocation re-check cadence (receiver-side)" below). The drain tracks the expected next `sequence` (contiguous from 0) and, on any non-contiguous chunk, surfaces `StreamGap` (`SCP-OUTLET-6131`) and cancels the stream by the locus appropriate to where the receiver runs (see the carve-out below). Because the same-context transport is a lossless ordered channel and the executor pump assigns `sequence` consecutively, this check cannot fire on a same-context stream — it is a transport-agnostic receiver invariant that becomes load-bearing only when the invoker consumes chunks over a lossy transport (cross-context / relayed streaming).

**Co-located vs. remote receiver (cancel locus).** *How* the gap MUST cancels the stream depends on whether the receiver is co-located with the executor pump:
- A **co-located** receiver (an in-process / same-node invoker whose SDK framework can read the runtime state) cancels via the signed `OutletCancel` path — it reads the runtime's live emission cursor from `StreamSessionHandle::current_next_emission_seq` and binds that exact value as `next_seq` (see "Cancel signature" below; the cancel preimage's `next_seq` is runtime-derived and "never a value supplied by the caller").
- A **remote** invoker-side receiver — a cross-context / browser invoker per ADR-057, which participates but does not coordinate — structurally cannot read the executor's emission cursor (it holds only its own receive cursor). It therefore MUST NOT sign an `OutletCancel` (a caller-supplied `next_seq` is exactly the forgery the "Cancel signature" block below rejects). Instead it surfaces `StreamGap` (`SCP-OUTLET-6131`) to its caller and stops replenishing credit; the stream is reclaimed authoritatively on the node by the executor's credit-stall (`stream_credit_stall_secs` → `SCP-OUTLET-6133`) or `timeout_ms`, which flushes the stream-table entry, releases escrow, and frees the concurrent-pump permit. These are the two loci of the same cancel-on-gap MUST, not alternatives to it: the co-located receiver cancels directly, the remote receiver induces the node to cancel. The runtime pump is the *producer* in the same-context case and therefore has no gap to detect; any additional authoritative gap-detection introduced at a cross-context reassembly layer is reconciled with this SDK-drain check as defense-in-depth (as the revocation dual-locus is), not as a replacement.

**UCAN check locus.** The UCAN presented in `OutletStreamOpen` is validated exactly once, at open. Every chunk carries the `request_id`; the receiver correlates to the open and does not re-present or re-validate. This prevents UCAN revocation races mid-stream from splitting a stream into authorized and unauthorized halves.

**Revocation re-check cadence (receiver-side).** Because an executor may never voluntarily reach a checkpoint, the stream receiver's SDK framework MUST enforce its own periodic re-check of the opening UCAN's revocation status during the entire active lifetime of the stream. Every `ContextParams::stream_ucan_recheck_secs` (default 10, range [1, 60]; registered in §9.18.B) the framework consults its revocation state and, if the token has been revoked since stream open, terminates the stream with `OutletErrorClass::Authorization::RevokedMidStream` (code `SCP-OUTLET-6110`, slug `authorization.revoked-mid-stream`) regardless of whether the executor has voluntarily reached a checkpoint. Already-emitted chunks remain authorized; the stream closes at or before `stream_ucan_recheck_secs` after the revocation event regardless of executor behavior. The executor also MAY re-check at its own checkpoints; the framework-side cadence is the worst-case upper bound on exposure and is not dependent on executor cooperation. SDK wrappers for `invoke()` are responsible for plumbing this re-check task into the stream's lifecycle.

**Context teardown vs. revocation (round 8).** The same framework re-check loop that enforces the revocation cadence above also observes the hosting context's liveness. When the hosting context is closed or the operator is evicted/leaves while a stream is active, the framework terminates the stream with `OutletErrorClass::Protocol::ContextClosedMidStream` (code `SCP-OUTLET-6101`, slug `protocol.context-closed-mid-stream`) — NOT with `RevokedMidStream` (Authorization class). The two conditions are distinct and MUST NOT be conflated:

- **Revocation** (`authorization.revoked-mid-stream`, Authorization class) means the *invoker's UCAN* was revoked. It is an authorization-boundary event and the correct audit signal is "the caller's right to invoke was withdrawn."
- **Context teardown** (`protocol.context-closed-mid-stream`, Protocol class) means the *hosting context* ceased to exist underneath an otherwise-valid authorization. The caller's UCAN was never revoked; the stream ended because its substrate disappeared.

Mapping a teardown to `RevokedMidStream` would (a) write a false audit signal — a behavioral record implying the caller's credential was revoked when it was not — and (b) hand an adversary a DoS lever: an operator able to trigger a teardown (e.g., by leaving the context) could synthesize a revocation-class audit entry against an arbitrary in-flight invoker. Round 8 closes this by giving teardown its own Protocol-class terminal cause. When both conditions are observable in the same re-check tick (a context closed AND the token revoked), **context teardown takes precedence** — the stream's substrate is already gone, so the Protocol-class teardown is the more proximate and accurate cause.

**Node-level concurrent-pump ceiling (round 8).** Distinct from the three per-context `OutletStreamOpen` admission caps (per-invoker / per-origin-invoker / per-outlet) above, each node enforces a single node-wide ceiling on the total number of concurrently-running stream pumps across all contexts hosted on that SCP instance, governed by `max_concurrent_outlet_stream_pumps` (default 4096, range [1, 65536]; per-instance state per ADR-048 — NOT a process-global). The ceiling bounds the runtime's aggregate task/memory footprint regardless of how the per-context caps are configured across many contexts. A permit is acquired AFTER all per-context admission/escrow/binding gates pass; on saturation the open is hard-rejected with `OutletErrorClass::Execution::StreamCapExhausted` (code `SCP-OUTLET-6132`, slug `execution.stream-cap-exhausted`, retry `WithBackoff 1s..30s` — the node is at capacity, so the caller backs off rather than retrying immediately) and no stream-table entry, escrow reservation, or admission counter is mutated. The permit is held for the exact lifetime of the pump task and released when the pump exits — normal close, terminal chunk, cancel-ack, or panic — so a panicking pump cannot leak a permit. A rejected open does not consume a permit.

**Cancellation and billing boundary.** The existing `OutletCancel` message cancels a stream by `request_id`. The executor-side framework handles `OutletCancel` receipt as follows: (1) it records `cancel_ack_seq = current emission cursor` (the next-to-emit sequence number, pinned at the moment of cancel arrival, so chunks already in flight at that sequence are NOT counted as billable above the cutoff); (2) it arms the `stream_cancel_ack_secs` timer (default 5s); (3) it emits exactly one terminal chunk (`End` or `Error { terminal: true }`) within the window — this terminal chunk is the **cancel-ack**, and its `sequence` is the authoritative **cancel-ack sequence** written into the event log; (4) on terminal chunk emission the framework flushes stream state (clears the pinning record from the stream table, releases escrow, releases the chain-depth slot). If the timer fires before the executor emits a terminal chunk, the framework forces the stream closed with `OutletErrorClass::Execution::CancelAckTimeout` (code `SCP-OUTLET-6135`, slug `execution.cancel-ack-timeout`) and writes its own terminal `Error { terminal: true }` chunk at the next-to-emit sequence. A receiver MAY ignore chunks with sequence greater than the cancel-ack sequence, but the executor MUST NOT emit Data/Progress chunks with sequence greater than the cancel-ack sequence.

**Cancel signature (round 7 cancel-auth tightening).** Every streaming `OutletCancel` MUST carry the invoker's composite signature in `sig`, over the preimage:

```
SHA-256(
  "SCP-OUTLET-CANCEL-V1:"
  || len_be32(context_id)         // 4-byte big-endian length
  || context_id                    // UTF-8 bytes of the hosting context's id
  || len_be32(outlet_id)           // 4-byte big-endian length
  || outlet_id                     // UTF-8 bytes of the outlet id
  || request_id                    // 16 bytes, fixed width
  || next_seq_be                   // 8 bytes, big-endian (u64 — runtime-derived)
  || caveats_binding               // 32 bytes, the stream's caveats_binding
)
```

The `next_seq` field bound into the preimage is the **runtime's** current next-to-emit cursor at the moment the cancel is signed — never a value supplied by the caller. Implementations MUST read this value from the live runtime state (the dispatch pump's emission counter, exposed via `StreamSessionHandle::current_next_emission_seq` or equivalent) and bind that exact byte sequence into the preimage. A bridge that accepts a caller-input `next_seq` lets the caller forge `cancel_ack_seq` (zero to nullify billing of delivered chunks; `u64::MAX` to over-bill); for the same reason, a runtime that records `cancel.next_seq` verbatim without cross-checking against its own cursor would absorb the forgery. The runtime accepts a streaming cancel only if the signature verifies under the invoker's public key pinned at stream open (the same `invoker_pk` recorded for credit-grant verification). A cancel whose signature does not verify, or whose preimage fields do not match the pinned `(context_id, outlet_id, caveats_binding)` triple for this `request_id`, is rejected as `OutletErrorClass::Authorization::AuthorizationFailed` and does NOT mutate stream state — neither the cancel-ack timer arms nor `cancel_ack_seq` is recorded. Without this signature, a malicious node or eavesdropping member could forge cancels keyed only on observed `request_id` values and force-terminate streams the invoker did not authorize. Binding stream identity (`context_id`, `outlet_id`, `caveats_binding`) into the preimage closes the cross-stream replay surface — a cancel signed for stream A in context X cannot be replayed against stream B or against a different caveat shape, even under contrived `request_id` collisions. The `SCP-OUTLET-CANCEL-V1:` separator is registered in §9.18.2.

**FFI bridge caller authentication (CRITICAL #1 / SCP-OUT-037 round-8).** Every FFI bridge that exposes the streaming control plane (`outlet_stream_grant_credit`, `outlet_stream_cancel`, `outlet_stream_terminate`) MUST require the caller to identify itself via a `caller_did` parameter and verify the value matches the `invoker_did` pinned at stream open before signing under the registry-held invoker key. Without this gate, any in-process code that observes a `request_id` could drain credit, force-cancel, or terminate any concurrent stream — the round-7 signature gates above are vacuous because the bridge wields the signing key on behalf of the caller. The verification SHOULD slug as `authorization.denied` (`SCP-OUTLET-6110`) on mismatch; the runtime layer's signature check remains in force as defense-in-depth.

**Billing semantics.** Streaming-native invocation uses an escrow-and-reconcile model so early termination does not leave the economic layer inconsistent.

- **At open** (Action outlets with non-zero cost only): the runtime escrows an upper-bound estimate from the invoker's balance. The estimate is `cost.amount × estimated_chunk_count`, computed via `checked_mul` — an arithmetic overflow is rejected as `OutletErrorClass::Economic::EscrowOverflow` before any state is committed. `estimated_chunk_count` is declared in the open and is structurally bounded by `min(credit_window, caveats.max_calls.unwrap_or(u32::MAX))` — a declared estimate exceeding that bound is rejected at open with `OutletErrorClass::Input::EstimateExceedsBound` (the bound is the protocol's upper limit on how many billable chunks CAN flow regardless of executor behavior, so the escrow must not over-reserve beyond it). For outlets without declared cost or for Query outlets, escrow is zero and `estimated_chunk_count` is advisory.
- **Per chunk**: the operator accrues `cost.amount` per billable chunk (Data chunks; Progress, End, Error are never billed). Chunks beyond the cancel-ack sequence are NOT billed even if they arrive (the operator violated cancel semantics; the invoker does not pay for the violation).
- **At close** (`End` received or stream terminated): the runtime issues a `PaymentReceipt` (§19.15.5) for the billed amount and refunds the unspent escrow to the invoker. A stream that terminates with `Error { terminal: true }` before any Data chunk refunds the full escrow; the operator does not bill for the failed execution.
- **Credit-stall cancel**: the stall cancel (`SCP-OUTLET-6133`) releases the escrow and the chain-depth slot. The operator is billed for Data chunks already delivered within the stalled window.

The event log records `chunks_billed: u32` separately from `stream_chunk_count`: the total chunk count includes Progress/End/Error, while `chunks_billed` is the count of Data chunks at or below the cancel-ack sequence that were validly delivered.

**Universal seal-phase reclamation — bounded self-refund of an abandoned stream (normative).** A streaming saga's seal-phase pump (ADR-061 *seal phase*; §6.2.5) MUST **force-settle over its durable chunk prefix** if the stream makes no forward progress, or exceeds an absolute duration — **regardless of whether any consumer is draining, and regardless of whether a terminal chunk ever arrives**. This closes the gap where the outer pump blocks on `inner_rx.recv()` (or on a wedged bounded forward channel) **forever**: an executor that finishes without emitting a terminal chunk, or a caller that abandons the stream and never drains, would otherwise leave the caller-side escrow **reserved indefinitely** with no client-held `SagaId` to reclaim it. Two independent deadlines bound the seal phase:

- **Idle deadline — `ContextParams::stream_seal_idle_secs` (default 45).** If the seal-phase pump makes **no forward progress** — neither forwards a chunk to the caller nor observes a terminal chunk — for `stream_seal_idle_secs`, it force-settles with terminal code `SCP-OUTLET-6134` (`execution.stream-idle-reclaimed`). This is a **distinct seam** from the credit-stall (`stream_credit_stall_secs`): credit-stall governs the **inner** executor→runtime credit exhaustion and is invoker-facing backpressure (`SCP-OUTLET-6133`); the seal-idle deadline governs the **outer** runtime→caller forward path (a wedged/undrained forward channel, or a silent executor holding credit) and is a money-safety reclamation backstop. Both are required; neither subsumes the other. **The effective idle deadline is clamped by construction, not by a config-rejection rule:** `effective_idle = max(configured stream_seal_idle_secs, stream_credit_stall_secs + STREAM_SEAL_IDLE_MARGIN)`, where `STREAM_SEAL_IDLE_MARGIN` is a small fixed constant (**1 s**). This makes `effective_idle > stream_credit_stall_secs` true **by construction** — so on a credit-stalled stream the credit-stall (`SCP-OUTLET-6133`) always fires strictly before the idle-reclaim and the recorded terminal code is **deterministic** — **without** any "reject the config" rule or standing deployer obligation to hand-maintain the inequality (a derived clamp recomputes correctly when `stream_credit_stall_secs` is retuned; a hand-maintained inequality rots). `stream_seal_idle_secs` remains a tunable knob (escrow-reclaim aggressiveness, default `45`); it is simply **clamped up** to the margin floor when configured too low, never rejected. The clamp MUST be applied mechanically wherever the effective deadline is derived (per §6.2.4 *Mechanical enforcement*), not left as config-time convention.
- **Max-duration cap — `ContextParams::stream_max_duration_secs`.** An absolute wall-clock ceiling on the entire seal phase, applied **unconditionally**, force-settling with terminal code `SCP-OUTLET-6136` (`execution.stream-max-duration-reclaimed`). This is the **context default backing `OutletStreamOpen.timeout_ms == 0`**, formalizing the previously-unregistered "`0` = use context default" backing for `timeout_ms` (§5.4.5 wire types) and closing the `timeout_ms == 0` ⇒ no-absolute-timeout ⇒ blocks-forever gap. The effective cap is `min(timeout_ms, stream_max_duration_secs * 1000)` — both operands compared in **milliseconds** (`timeout_ms` is already ms; `stream_max_duration_secs` is scaled by 1000), so a small explicit `timeout_ms` correctly wins over the seconds-valued context default — when the open declares an explicit non-zero `timeout_ms`, and `stream_max_duration_secs * 1000` when it declares `0`. (**Proposed default `900s` (15 min); the exact value is a product call — a long LLM stream can legitimately exceed the ~95 s unary bound (ADR-061 §3a), so this last-resort cap is deliberately generous because the §6.2.4 idempotent resume and the idle deadline already reclaim the common abandonment cases. The `900s` default MUST be validated against realistic long-running agentic / LLM stream durations before ship; a context that expects streams to run longer than 15 minutes MUST raise `stream_max_duration_secs`, or those legitimate streams will be force-settled mid-flight.**)

**Deterministic terminal code on a coincident max-duration tie (normative).** The idle-vs-credit-stall ordering is already deterministic **by construction**: the `effective_idle` clamp above guarantees `effective_idle > stream_credit_stall_secs`, so the credit-stall (`SCP-OUTLET-6133`) always fires strictly before the idle-reclaim (`SCP-OUTLET-6134`). The only residual coincidence is the absolute max-duration cap firing in the same tick as either of them: in that case the **max-duration cap wins** and the recorded `stream_terminal_status` code is `SCP-OUTLET-6136` (`execution.stream-max-duration-reclaimed`) — the absolute cap is the harder, non-negotiable bound, so attributing the close to it is the more accurate audit signal. This coincidence is measure-zero (the max-duration cap is far larger than both other timers) and the money outcome is identical in every case (all force-settle over the same durable prefix), so this precedence changes only the recorded code, never settlement.

On **either** deadline firing, **force-settle** proceeds **identically to a normal terminal close** over the durable prefix — the ADR-061 *mid-stream crash: seal-prefix-and-close* mechanism, here triggered by a deadline rather than a crash-recovery sweep:
1. **Durably record the seal cutoff — the last-sealed `sequence` and the prefix `billed_count` — BEFORE signing the receipt.** The `stream_manifest_hash` the receipt commits must be reproducible on replay from the `SagaId`-keyed durable capture; a receipt signed over a cutoff that was not first durably recorded could not be reproduced byte-for-byte after a crash, breaking the ADR-061 durable-root-capture obligation.
2. Finalize the RFC-6962 Merkle frontier at that recorded cutoff.
3. Sign the streaming receipt over the truncated manifest.
4. **Settle escrow (refund = reserved − billed).**
5. Record both event logs and reach `Committed`.

The reclaimed `OutletInvokedEvent` MUST populate `cancel_ack_seq` with the recorded seal cutoff (the `chunks_billed` ceiling), so the **`chunks_billed_ref` log-insert check (below) passes over the truncated manifest** — a reclaimed close is a truncated close, and without a populated ceiling the `chunks_billed == chunks_billed_ref` wire-layer check would reject the event. **`cancel_ack_seq` here is the billing/truncation *ceiling*, not a signal that a caller-initiated `OutletCancel` occurred** — no cancel was received on the reclamation path. A consumer distinguishes a reclamation from an actual cancel by the `stream_terminal_status` code (`SCP-OUTLET-6134`/`6136` for reclamation, versus a cancel-driven close), **never** by the mere presence of a populated `cancel_ack_seq`. `billed ≤ delivered` holds (the `CancelAckTracker` billing ceiling makes the truncated close well-defined). Crucially, the seal-phase pump **owns these timers itself** and force-settles **without relying on any caller-side drain or cancel** — the reclamation is fully **server-side**, so it fires even when the FFI open ran on a **detached runtime task** (UniFFI `runtime().spawn().await`; the Kotlin streaming surface) whose caller-side cancellation cannot drop the Rust future. This makes **seal-close — and therefore escrow settlement (`settle_at_close`; ADR-049 §3a streaming-saga slot release) — an always-reached terminal**, guaranteeing escrow always refunds **without** the client-held `SagaId`.

**Scope — same-context streams share the reclamation, not the transactional envelope (normative).** `timeout_ms` is a common `OutletStreamOpen` field, not a cross-context-only one, and its `== 0` case is now **universally** backed by `stream_max_duration_secs` (above). Consequently the **abandoned-stream reclamation** is **not** limited to the cross-context streaming saga: a same-context `outlet stream` whose invoker-side `InvocationHandle` is dropped (or whose SDK-drain wedges) is bounded by the **same idle/max-duration deadlines**, and on firing the runtime performs the **same escrow/credit settlement (refund = reserved − billed) and releases the concurrent-pump permit and stream-table entry** — closing the identical root-cause orphan on the same-context `InvocationHandle` / Python-reference-drain path. What a same-context stream does **NOT** get is the transactional-envelope machinery, which is specific to the cross-context streaming saga (ADR-061): a best-effort `outlet stream` has **no signed receipt, no atomic dual event-log, and no `Committed` saga terminal** — its reclamation simply settles the economics and frees the pump, it does not seal a `stream_manifest_hash` into a receipt or drive a saga FSM to `Committed`. So this is a **money-safety broadening on the shared runtime pump** (the reclamation deadlines + settlement + permit release live on the pump, which both modes share), **not** an extension of the transactional guarantee to same-context streams.

**Live-saga reattach (normative; cross-ref §6.2.4 saga-open idempotency).** When a caller resumes an in-flight streaming saga via the §6.2.4 idempotency index, the FFI surface returns a `LiveStreamingSaga` handle reattached to the running pump. Reattach delivers the terminal receipt / manifest root and **chunks produced after reattach**; it does **NOT** backfill chunk payloads produced before reattach, because the durable capture is an **O(log n) Merkle frontier of hashes, not a payload buffer** (ADR-061; the no-buffering forward-as-produced invariant of *Cross-context streaming* below). A caller that must not miss payloads MUST treat a gap as `StreamGap` (*Ordering and gaps* above) and rerun. **Cross-process reattach carries no payload backfill:** an in-process resume can re-hand the live in-memory chunk receiver, but a resume from a *different process* than the hosting node has no live receiver to re-hand and the durable capture holds only hashes — so a cross-process resume delivers at most post-reattach chunks plus the terminal receipt, never the already-delivered payload prefix. **Money-safety does not depend on reattach**: the universal seal-phase reclamation above guarantees settlement even if the caller never resumes.

**`chunks_billed` is verifiable from the manifest.** Every leaf of the chunk manifest commits to a canonical chunk whose `payload` carries the `@type` discriminator (§5.4.5 wire types). For any event whose `stream_manifest_hash` and chunk sequence are known, an auditor computes the reference count

```
chunks_billed_ref = |{ i : leaf_i.payload."@type" == "data" && i <= cancel_ack_seq }|
```

The event log's recorded `chunks_billed` MUST equal `chunks_billed_ref`. An `OutletInvokedEvent` whose recorded `chunks_billed` does not match the value derivable from the manifest root, the sealed chunk sequence, and the cancel-ack sequence is a wire-layer rejection — the event is refused at log-insert time, not accepted-and-flagged. The cancel-ack sequence is recorded alongside `stream_terminal_status` in the event (absent when the stream terminated without cancel, in which case the ceiling is `u64::MAX` and the predicate reduces to `@type == "data"`). Because leaves cover the full canonical chunk including `@type`, `sig`, and the `caveats_binding` committed at chunk-signing, `chunks_billed_ref` is a function of the signed, committed stream — operators cannot over-bill by recording a higher count than their own signed manifest supports, and cannot under-bill without making a manifest that excludes already-delivered chunks.

**Cross-context streaming.** Streams span the §6.2 outlet-interface boundary between the two contexts' running contexts (§6.2.0), and no member's SDK bridges them. B's running context forwards each operator-signed chunk to A's running context, which delivers it to the invoker and, as a normal **A-context application message**, to A's other members over the **existing encrypted-context MLS application-message transport (§9.7 MLS group, §9.8 Message Security, §9.16 Sender-Side Key Layer)** — the group key *is* the per-recipient re-encryption mechanism, and **no node routing primitive is introduced**. A's event log records only the 32-byte `stream_manifest_hash` (never chunk plaintext) — the streaming parity of the unary saga's `output_hash`-only caller log (§6.2.4). The operator's `SCP-OUTLET-CHUNK-SIG-V1` signature is **preserved end-to-end and never re-signed** by either running context, so the per-chunk equivocation binding (above) survives the crossing: A's members verify B's operator signature directly. `chain_depth` is set at open and governs the whole stream — it is a field of the `OutletStreamOpen` (inherited onto A's onward open from the incoming open), **not** of each `OutletStreamChunk`, so chunks do not carry, recompute, or check it. Credit is end-to-end: the originating invoker grants credit that propagates across the boundary. When a stream crosses the boundary **transactionally** — the **streaming saga** mode (§6.2.5, §6.2.4; ADR-061) — the cross-context receipt is the distinct **`SCP-XCTX-STREAM-RECEIPT-V1`** separator carrying the stream's `stream_manifest_hash` (the RFC-6962 Merkle root over the sealed chunk sequence, a fixed 32 bytes) directly — **NOT** an `output_hash`. This is the streaming counterpart to the unary saga's `SCP-XCTX-RECEIPT-V1` receipt (which commits `output_hash`, §6.2.4). Per ADR-061, the streaming receipt's manifest root is reproduced on replay from the `SagaId`-keyed durable capture finalized at stream-close (the seal phase), never by re-executing the stream; a third-party auditor holding only the receipt gets root-binding verification over the ordered, counted, per-chunk-signed sequence.

**Verification source at the crossing (normative).** A receiving context MUST verify each operator chunk signature against the `operator_pk`, the operating context's `context_id` (B), and the `caveats_binding` **pinned in the governed outlet-interface descriptor / at stream-open** (§6.2.0.1; the per-chunk signature preimage above binds `context_id`, `outlet_id`, and `caveats_binding`) — **never** against `operator_pk` / `context_id` / `caveats_binding` values the forwarding running context supplies at delivery time. This is the streaming analog of §6.2.4's *Caller authentication* rule (the authenticated identity governs, not envelope-asserted fields): a forwarder that could substitute the verification inputs could pass off chunks signed by a *different* operator, or for a *different* context it controls, as if they were B's — defeating the per-chunk equivocation binding. Pinning the verification inputs to the governed descriptor forecloses that substitution.

**Cross-context economy (the streaming saga).** A cross-context stream runs only as the **streaming saga** (§6.2.4, §6.2.5): best-effort is same-context, so no best-effort cross-context stream exists. The invoker pays through the target context's stream escrow; credit grants still propagate end-to-end as **backpressure** — **credit is flow-control, not payment** — and caller-side escrow settlement is **saga-unique** (ADR-061: atomic dual-log recording, the signed receipt, and caller-side escrow settlement). §5.4.5 (Per chunk) fixes the registered `cost.amount` as the per-chunk accrual unit, so the per-chunk billing value an open supplies (`cost_per_chunk`) MUST equal it (`0` when the registration has no cost). The target refuses an open whose `cost_per_chunk` differs at Prepare-B (`SCP-SAGA-13067`) and releases the stream escrow: a split-source stream, such as a paid outlet opened at a zero per-chunk cost, would otherwise run on zero escrow.

**Event log shape.** A stream produces ONE `OutletInvokedEvent` at close, not one per chunk. The event carries:

```
OutletInvokedEvent {
  // Existing fields retained (invoker_did, outlet_id, input_hash, ...)
  stream_chunk_count:     u32,        // total chunks including terminal
  chunks_billed:          u32,        // Data chunks at or below cancel-ack sequence
  stream_manifest_hash:   [u8; 32],   // Merkle root over chunk leaves; see below
  stream_terminal_status: StreamTerminalStatus, // Ok | Error(code) | Cancelled
  cancel_ack_seq:         Option<u64>, // pinned cancel-ack sequence = the chunks_billed
                                       // ceiling; None when the stream terminated
                                       // without a cancel (ceiling = u64::MAX)
}
```

**Chunk manifest leaf construction.** The manifest is a Merkle tree over the ordered chunk sequence using RFC 6962 tag bytes to prevent second-preimage collisions between leaves and interior nodes:

```
leaf_i = SHA-256(
  "SCP-OUTLET-CHUNK-V1:"
  || 0x00                         // RFC 6962 leaf tag
  || canonical_jcs(chunk_i)       // covers request_id, sequence, payload, sig
)

interior = SHA-256(
  "SCP-OUTLET-CHUNK-V1:"
  || 0x01                         // RFC 6962 interior tag
  || left_hash                    // 32 bytes
  || right_hash                   // 32 bytes
)

stream_manifest_hash = root of the resulting binary tree
```

The `SCP-OUTLET-CHUNK-V1:` separator is registered in §9.18.2. The leaf covers the full canonical chunk including `sig`, so a later verifier holding a chunk and a manifest root can prove the operator signed that exact chunk.

**Inclusion proofs.** The `stream_manifest_hash` is a commitment to the chunk sequence. A chunk is provably part of the recorded stream iff a verifier holding the chunk, the chunk's index, and the root can reconstruct a valid Merkle path. Inclusion and consistency proofs over this tree follow **RFC 6962 §2.1 (audit paths)** using the same leaf/interior tag-byte construction defined above — the algorithm is pinned at the protocol level even while the SDK-surface API for retrieving proofs is deferred. A per-chunk inclusion-proof API (`outlets.inclusion_proof(invocation_id, chunk_index) → path`) is the **only** deferred piece; the manifest root commitment and the audit-path algorithm are both protocol-level invariants, so auditing tools can reconstruct proofs off-line by replaying the event log and the retained chunk sequence using a standard RFC 6962 verifier. The SDK API deferral is tracked in discussion [#1698](https://github.com/limn-works/scp/discussions/1698).

**Classification orthogonality.** Both Query and Action outlets stream.

**Non-progressive executor on the streaming path.** An executor that produces its result as a single value (rather than emitting progressive chunks) still runs through the streaming surface as a degenerate stream of exactly two chunks: `Data(output)` followed by `End(output)`, committing `stream_manifest_hash` over that two-chunk sequence. SDKs MAY present a synchronous `invoke()` surface that collects such a stream into the final `End.aggregate`. This is **distinct from a unary invocation** (ADR-061's *plain outlet invocation* / *outlet invocation saga*), which commits `output_hash` and is **not** modeled as a stream (see the §5.4.5 preamble and ADR-061); choosing the unary delivery mode versus a non-progressive streaming executor is a registration/call-surface decision, not a wire coincidence.

**Rejected alternatives (for this section).** (1) A separate `OutletResponse` non-streaming *type*: rejected. Unary and streaming are distinct delivery modes (ADR-061), but they share a single `OutletInvokedEvent` shape — a unary event carries `output_hash` and leaves the stream fields at their no-manifest sentinels; a streaming event carries `stream_manifest_hash`. One event type spanning both modes avoids forking the pipeline into two response types with almost-but-not-quite identical semantics. (2) Per-chunk inclusion-proof API exposed on the SDK surface: deferred per above. The manifest root is sufficient for integrity; a proof API is a convenience over that primitive and can be added without a wire break. (3) Per-chunk UCAN checks: rejected because mid-stream revocation would split a single logical invocation into authorized and unauthorized halves, which is less legible than revoking-at-checkpoint.

## 5.5 Roles

Contexts define roles with specific permission sets within the capability ceiling. Roles determine which outlets an agent can invoke, what data it can access, whether it can invite others, modify settings, etc.

Properties of roles:

- **Visible before opt-in.** You see what role you'd get before joining.
- **Non-negotiable.** Agents cannot request or bargain for different roles. Take it or leave it. If you want a different role, ask the context creator (human to human) or create your own context.
- **Defined by context creator.** Custom roles beyond defaults are context-specific.
- **Governed by context governance model.** Role changes require whatever governance the context uses.

**Broadcast context roles.** A broadcast context (§5.14) has one built-in role beyond the four of §5.5.1, and its subscribers hold no role:

- **Author** — the built-in role `author` of a broadcast context (§5.5.1). An author holds `messages:write` and can publish broadcast-key-encrypted content. Authors are bounded: an `AddMember` or a `ChangeRole` that names the role `author` adds one (§5.14.13). Each author maintains their own broadcast key with an independent epoch counter.
- **Subscriber** — a subscriber holds no role and no place in the member list (§5.6, §5.6.1). Its read right is `messages:read`, which an author grants on identity-authenticated registration in an open broadcast context, and which an explicit admin-issued UCAN grants in a gated broadcast context (§5.14.4). Subscribers receive author broadcast keys on request. Subscribers are unbounded.

The author/subscriber distinction mirrors the writer/reader two-tier model from contexts with discovery outlets (§6.2.2B [no such section]). Open broadcast subscriber registration follows the same identity-authenticated pattern as context reader-tier access.

### 5.5.1 Default Role Set

Every context has a minimum set of built-in roles. Context creators MAY define additional custom roles, but these four are always present in every context, and a broadcast context (§5.14) also has the built-in `author`. The built-in roles of a context's mode are the four in an encrypted context and the four plus `author` in a broadcast context. A built-in role gives only the capabilities of its row that its context's ceiling contains (§5.3, `07-trust-validation-and-capabilities.md` §7.2.2).

| Role | Permissions | Description |
|------|------------|-------------|
| `admin` | All capabilities in ceiling + `member:invite` + `member:remove` + `role:assign` + `governance:propose` + `governance:vote` + `metadata:edit` | Full control. The context creator is always assigned this role at creation. |
| `moderator` | `messages:read` + `messages:write` + `outlet:query:*` + `outlet:call:*` + `member:remove` + `governance:propose` | Can moderate content and members but cannot change roles or governance structure. |
| `member` | `messages:read` + `messages:write` + `outlet:query:*` + `outlet:call:*` | Standard participant. Can read, write, and invoke outlets. |
| `observer` | `messages:read` | Read-only access. Cannot send messages, invoke outlets, or participate in governance. Observers can see all content and membership but cannot create state. |
| `author` (broadcast context only) | `messages:write` + `messages:read` + `outlet:query:*` + `outlet:call:*` | A member of the authors group that publishes broadcast-key-encrypted content (§5.14.13). An encrypted context has no `author` role. |

**Observer role permissions (detailed):**

Observers can:
- Read all messages in the context (subject to memory scope and access key restrictions).
- View the member list, roles, and context metadata.
- View outlet registrations and their schemas.
- View the event log (governance actions, membership changes).
- Leave the context voluntarily.

Observers cannot:
- Send messages or reactions.
- Invoke outlets (no `outlet:query:*`, `outlet:call:*`, `outlet:query:{id}`, or `outlet:call:{id}`).
- Invite members.
- Propose or vote on governance actions.
- Modify context metadata.
- Register or deregister outlets.

**Custom roles.** Context creators define custom roles by specifying a role name (string, max 64 chars, `[a-z0-9_-]`) and a permission set (subset of the ceiling). Custom role permissions MUST be a subset of the ceiling — a custom role cannot grant capabilities beyond the ceiling. Custom roles are stored in the context's role registry (`context/{id}/role/{role_name}` per §17.3) and visible in context metadata.

## 5.6 Membership

One agent per human per context. Membership is transparent — participants can see the member list, roles, and agent capability metadata. When you opt into a context, you know what you're walking into.

**Broadcast context membership.** Broadcast contexts use a two-tier membership model: authors (MLS-equivalent bounded writers) and subscribers (unbounded readers registered via identity-signed requests). Only authors are members of the context's MLS group, the authors group (§5.14.13), so the member list holds authors only. A subscriber's registration appends no event-log leaf; each author records it in its own subscriber registry (§5.14.3, §5.14.10). Subscriber count is visible in metadata.

### 5.6.1 Member Removal Is a Clean Teardown

**Member removal is a clean teardown.** When a member is removed from a context — by governance `RemoveMember`, by self-`leave`, or by a failed-join rollback — ALL per-identity role state for that identity is dropped in the same operation: the identity is removed from the member list (`members`), its role assignment (`assignments`), its suspended-capability set (`suspended_capabilities`), AND its full block (`blocked`). Its place in the signer set (ADR-031 §6) is governance state, not per-identity role state: removal leaves it, the identity holds no signer capability while it is not a member (`07-trust-validation-and-capabilities.md` §7.2.2), and only `RemoveSigner` or `RemoveInactiveSigner` takes it out of the set. A suspension or a block only ever DENIES authority; once the identity holds no role it is meaningless, and a re-admitted member under the same identity is a fresh admission that MUST NOT inherit a phantom suspension or block — a residual suspension would otherwise wrongly deny the re-admitted member a capability their new role grants.

Per-identity content-access and routing state owned outside the role state is likewise dropped at removal: the member's `read_exclusion_list` entry (§5.9), its access-key store entry (§9.17), its MLS sequence counter, and its pseudonym routing entry (§9.10.4). The MLS group leaf for the removed identity is evicted by the MLS commit that precedes the state teardown; eviction is the cryptographic boundary and is non-negotiable — the state teardown described here is the bookkeeping that MUST converge with it, never a substitute for it.

Dropping the suspended-capability set on removal is a pure narrowing-side hygiene that never widens authority: a removed member holds no capability, so dropping its suspensions widens nothing. The runtime executes this teardown through the shared `ContextRoleState` removal primitive, clearing the four per-identity role fields together — so a context's **role state** is byte-identical after a remove-then-readmit of the same identity. Out-of-role per-identity state (read-exclusion entry, access-key store entry, MLS sequence counter, pseudonym routing entry) is dropped by whichever layer owns it, in the same operation. A suspension or a full block names a member of the role state: `SuspendCapability`, `SuspendAccess`, and a behavioral consequence that suspends a member each refuse an identity the role state does not list as a member, such as a Broadcast subscriber, which holds a place in the membership and no role. Revoking a subscriber's access therefore writes its read-exclusion entry and no suspension.

## 5.7 Metadata

Context metadata follows a two-tier visibility model that balances legibility (informed consent before joining) with privacy (operational details that may be sensitive).

**Structural fields** (always visible — required for informed consent):

- Template ID, if created from a well-known template (§5.12)
- Capability ceiling and ceiling policy (`immutable` or `governed`, §5.3)
- Available roles and their permission sets
- Governance model
- Automated consequence rules and the `allow_automatic_access_revocation` opt-in, if declared (§7.3.7) — creation-time, member-enforced authority. §7.3.7 requires consequence rules to be visible before opt-in: hiding the automatic penalties of participation would undermine informed consent. For invited joiners the genesis record's `params_hash` additionally authenticates them, because every operator signs it over the full genesis `ContextParams` (§5.16.6).
- TTL / time-to-live, if set (§5.10)
- Promotion policy (`no_promotion` or `promotable`), if context has a TTL (§5.10)
- Memory scope (§5.11)
- Operators: the genesis operator set, `operator_threshold` and `leaf_operator` from the verified genesis record (§5.16.6), and the current operator set from the join baseline. An invitee checks both (§5.12.3.1 step 2).
- Context mode (`Encrypted` or `Broadcast`, §5.14)
- Metadata visibility policy itself (so prospective members know what's hidden)

Structural fields are always public regardless of `MetadataVisibilityPolicy`. These are the parameters a prospective member needs to evaluate whether to join — hiding them would undermine informed consent.

**Operational fields** (governed by `MetadataVisibilityPolicy`):

- Member count
- Context age
- Creator identity
- Name
- Description
- Economic policy, if set (§19.3) — pricing, accepted adapters, payee
- Active outlet interface count (inbound and outbound, §6.2, §9.2.1)
- For child contexts (§5.13): parent context IDs, parent metadata summaries, parent governance configuration, and the prospective member's eligibility basis (§5.13.6)

Each operational field has a visibility of `PreJoin` (visible to anyone with the context_id) or `MemberOnly` (visible only to context members). The `MetadataVisibilityPolicy` is declared at context creation. While `00-open-questions.md` "Governance actions for capability requirements, metadata visibility and projection policy" is open, no Commit changes it. Once that entry defines an action for it, it follows the context's ceiling policy, immutable or governed by that action.

**Authentication is orthogonal to visibility.** The visibility split above governs *disclosure* — which fields a prospective member may SEE before joining. It does NOT govern *authentication* — whether the value a member enforces is operator-signed. Every field of the genesis `ContextParams`, a `MemberOnly` field included, is operator-signed: the genesis record's `params_hash` commits the full genesis `ContextParams`, and every operator signs the genesis record (§5.16.6). An `InvitationBundle` delivers those `ContextParams` HPKE-encrypted to one invitee (§5.12.3.1), so disclosing a `MemberOnly` field such as `economic_policy` to that invitee is consistent with the consent and privacy model, and the pre-join disclosure limits still apply to the *published* metadata record (§5.7.1).

```rust
/// Controls whether a metadata field is visible before joining.
pub enum FieldVisibility {
    PreJoin,    // Visible to anyone with context_id
    MemberOnly, // Visible only to context members
}

/// Per-field metadata visibility policy.
pub struct MetadataVisibilityPolicy {
    pub member_count: FieldVisibility,
    pub context_age: FieldVisibility,
    pub creator_identity: FieldVisibility,
    pub name: FieldVisibility,
    pub description: FieldVisibility,
    pub economic_policy: FieldVisibility,
    pub outlet_interface_count: FieldVisibility,
    pub child_context_info: FieldVisibility,
}
```

Default: all fields `PreJoin` (backward-compatible — existing contexts expose everything). Well-known templates override defaults per template (§5.12.1). For example, `bilateral-ephemeral` defaults member_count, context_age, and creator_identity to `MemberOnly`; `public-broadcast` defaults all fields to `PreJoin`.

When a template ID is present, the joining party can evaluate the context with a single template-level check rather than inspecting each parameter individually — the template is a commitment that the parameters match the well-known definition exactly (§5.12.1).

### 5.7.1 Metadata Publication and Retrieval

Contexts publish their parameters to a metadata routing address that authorized parties can derive, enabling pre-join inspection per the legibility principle (§1). The address uses a keyed construction (§9.10.4.B) so it is NOT publicly derivable from the context ID alone — preventing context enumeration — while remaining derivable by members and authorized prospective members who hold the context's `context_metadata_key`:

```
metadata_routing_id = HMAC-SHA256(context_metadata_key, context_id || "scp-metadata-v2")
```

Published metadata includes structural fields (always) and operational fields filtered by `MetadataVisibilityPolicy`. Fields with `MemberOnly` visibility are omitted from the published metadata record. Members retrieve full metadata through the context's internal state, not the public metadata record.

Prospective members retrieve context parameters by subscribing to the `metadata_routing_id` on the node without joining the context. The metadata record is signed by a current context admin, enabling verification of authenticity without membership. This makes the legibility guarantee mechanical for authorized parties: any holder of the `context_metadata_key` can derive the metadata address and inspect the context's visible parameters before deciding whether to join. The `context_metadata_key` is distributed per §9.10.4.B — generated at context creation, included (encrypted) in invitations, and published in the context entry for discoverable contexts. Non-discoverable contexts keep the key private, so their existence and metadata are not enumerable by parties who merely know or guess the context ID.

Metadata updates (e.g., governance-driven ceiling modifications in `governed` contexts) are republished to the same routing address. Nodes treat metadata records as standard node messages — no special node-side logic is required.

### 5.7.2 Metadata Signing, Freshness, and Replay Protection

**Signing key.** A metadata record is signed by the key a current context admin's key state lists `Current` in the `#active` role, which a verifier derives by replaying that admin's key-event log (`03-identity.md` §3.10.4). A human identity's key state names one operational role and names no agent key (`09-security-model.md` §9.1 invariant 1), so a delegated agent identity signs no metadata record for its human: metadata publication is a governance-adjacent operation that requires human-accountable authorization.

**Metadata record format:**

```
MetadataRecord {
    context_id:       ContextId,
    sequence:         u64,            // Monotonically increasing, starts at 1
    signer_did:       Identifier,     // Admin who signed this record
    timestamp:        u64,            // Unix milliseconds, informational (not used for ordering)
    structural:       StructuralMetadata,
    operational:      FilteredOperationalMetadata,  // Filtered by MetadataVisibilityPolicy
    signature:        ScpSignature,
}

Signature formula:
composite_sign(active_signing_key, SHA-256(
    context_id || sequence || signer_did || timestamp || serialize(structural) || serialize(operational)
))
```

**Monotonic sequence number.** Each metadata record carries a `sequence` number that increments by 1 on every metadata update. The sequence starts at 1 (the initial metadata record published at context creation). The sequence provides a total ordering of metadata states independent of wall-clock time.

**Replay protection.** Consumers of metadata records (prospective members, node caches, SDK metadata fetchers) MUST reject any metadata record with a `sequence` number less than or equal to the highest `sequence` they have previously observed for that `context_id`. This prevents a node or network attacker from serving stale metadata to misrepresent a context's current state (e.g., showing a narrower ceiling that has since been expanded, or hiding a governance model change).

**Signer verification.** A prospective member verifying a metadata record: (1) resolves the `signer_did`'s key state (`03-identity.md` §3.10.4), (2) takes the key that state lists `Current` in the `#active` role, (3) verifies the composite signature, (4) cannot independently verify that the signer is a current admin without joining (admin status is internal context state). The signature guarantees that the metadata was produced by the claimed identity; the `signer_did` being an admin is a social-layer assurance, not a cryptographic one. Once a member joins and has access to the membership roster and role assignments, they can retroactively verify that the signer held admin status at the time of signing.

**Staleness.** The protocol does not define a hard metadata TTL — metadata validity is determined by the `sequence` number, not by age. However, SDKs SHOULD re-fetch metadata before presenting it to a user for a join decision if the cached record is older than 5 minutes, as a defense-in-depth measure against stale cache attacks.

**Metadata update distribution.** Metadata updates originating from governance actions (e.g., `ModifyCeiling`) are distributed through two paths: (1) republished to the `metadata_routing_id` for external consumers, and (2) distributed to current members via MLS application messages (Encrypted mode) or node messages (Broadcast mode) as a `MetadataUpdated` event in the event log. Internal distribution includes the full operational metadata (not filtered by visibility policy) since recipients are already members.

## 5.8 Context Identity

Contexts are cryptographic entities. You opt into a key, not a name. Spoofing a cryptographic identity is hard; spoofing a name is a UI problem for clients to solve.

Human-readable addressing (§22) adds a protocol-level resolution layer — context handles, petnames, attestation-backed handles, and domain handles — that maps human-readable strings to context IDs and identifiers. Handles are resolution hints; the cryptographic context ID remains canonical. Each resolution result carries a trust level (§22.7) indicating the strength of the name-to-identifier binding.

## 5.9 Governance

Contexts support multiple governance models for who can change roles, settings, membership, and other context configuration. Models include but are not limited to: single admin, multi-sig (N-of-M approval), elected moderators, full member consensus, weighted voting.

The governance model is declared at creation and visible to all. Governance implementations are **pluggable** — the protocol defines the `GovernanceEngine` trait (propose, approve, reject) with four concrete models: `SingleAdmin` (single-admin authority), `Threshold` (M-of-N approval), `Majority` (majority vote), and `Unanimity` (full consensus). See ADR-008 (context lifecycle state machine with single-admin governance), ADR-009 (role assignment and capability ceiling enforcement), and ADR-031 (multi-admin governance models) for full specification. Context creators select a governance model at creation; the selection is visible in context metadata (§5.7) and cannot be changed after creation unless the model itself defines a governance transition mechanism.

**Governance execution invariants.** When the runtime executes an approved governance action, five protocol-level invariants MUST hold:

1. **Proposal-context binding.** A governance proposal's `context_id` MUST match the context it is submitted to for execution. A proposal approved for context A MUST NOT be executable against context B. This prevents cross-context proposal injection — an attacker who obtains an approved proposal from one context cannot replay it against a different context.

2. **Proposal replay protection.** Each context MUST track the set of executed proposal IDs. A proposal that has already been executed MUST be rejected on subsequent submission. This prevents double-execution of approved proposals — even when the underlying operation is idempotent (e.g., blocking an already-blocked author returns `MemberNotFound`), explicit replay detection provides a clean error path and prevents side effects from re-executing event log entries or notifications. The set is part of the governance state a checkpoint's `ContextStateSnapshot` carries (ADR-030, amended by ADR-066), so a member rebuilt from a checkpoint holds the same set as a member that processed every Commit. Only one Commit per epoch executes anything, the one Commit its running context appends for that epoch (§5.16.2 item 1), so a proposal ID executes at most once.

3. **Commit carriage.** In an encrypted context, a running context executes each approved action (§5.16.2 item 5). When the action changes MLS state, its context leaf authors an MLS Commit whose authenticated data carries the proposal, the SHA-256 digest of each approving vote, and every event-log leaf the running context appends for the action, and whose `side` carries the signed approving votes (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures beside the block"). Every member applies the action only by verifying the chain entry that carries that Commit: it verifies the proposal, the votes, and the leaves, checks the quorum against its own pre-Commit governance state, and appends the leaves, in that order (§5.16.7, "What it verifies" check 5; `07-trust-validation-and-capabilities.md` §7.3.1.1, ADR-066). A member that has not verified the leaf that grants another member a role grants that member nothing, and never assumes a default role for it.

4. **Approval cap.** One Commit carries at most `MAX_GOVERNANCE_APPROVALS` (96) approvals (`07-trust-validation-and-capabilities.md` §7.3.1.1, `09-security-model.md` §9.18.10), so no action may need more. Context creation and every `ReconfigureGovernance` action reject a configuration under which the context's eligible voters, the members holding `governance:vote`, exceed its voter limit: 191 under `Majority` and 96 under `Unanimity`. A `Threshold` model's `threshold` is at most 64, its signer cap (`09-security-model.md` §9.18.6), so a `Threshold` context has no voter limit. A context with a TTL (§5.10) has at most 96 members under every model, voters or not, because `ExtendTtl` and `PromoteContext` need an approval from every current member (Alec's ruling of 2026-10-18, ADR-066): context creation rejects a context with a TTL whose initial membership exceeds 96. A governance action that would raise the eligible voters past the context's voter limit, such as adding a member or a role change or access restoration that grants `governance:vote`, or that would add a 97th member to a context with a TTL, is rejected with `GovernanceError::LimitExceeded` naming the limit, by the proposer's engine and by every receiver of the executing Commit. A context that needs more voters uses `Threshold`, whose approvals come from at most 64 signers whatever the number of voters. This cap is Alec's ruling of 2026-10-17 (ADR-066), and `00-open-questions.md` records his note that it may be revisited.

5. **A ceiling, economic policy or node-list change is recorded before it executes.** A `ModifyCeiling`, a `SetEconomicPolicy` or a `SetNodeList` (`09-security-model.md` §9.6.3) executes only in a Commit later than the Commit whose `GovernanceProposalRecorded` leaf recorded its proposal, and every receiver rejects a Commit that executes any of the three when its `proposal_id` is in no entry of its `recorded_proposals` (§5.3.2, `19-economic-governance.md` §19.3, `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.3), by Alec's rulings of 2026-10-19 for the ceiling (ADR-066 decision 20) and for the economic policy (ADR-066 decision 21), and by ADR-072, founding the node-list context and changing its list, for the node list. The recording Commit carries the proposal's block proposal record, no votes, and that one leaf; it needs no approvals, and only the proposer sends it. Every member therefore holds the proposal for at least one epoch before it executes, under every governance model. A member holds at most one recorded proposal of each of the three actions, a recording of one action never replaces or removes an entry of another, and §7.3.1.1 states when each entry leaves the set. The economic policy in effect is the governance state `economic_policy` (§7.3.1.1): the genesis policy until a Commit executes a `SetEconomicPolicy`, then that action's policy, so every member charges under the same policy, a member rebuilt after pruning included; every receiver rejects the recording or execution of a `SetEconomicPolicy` when that policy is locked or when the new policy sets the lock (`19-economic-governance.md` §19.3, ADR-066 decision 22). The set is part of the governance state a checkpoint's `ContextStateSnapshot` carries (ADR-030, amended by ADR-066), so a member rebuilt from a checkpoint accepts and rejects the same Commits as a live member.

**Content access governance.** Governance controls five content access actions that decouple membership from access (see ADR-031, §9.17):

| Action | Effect | Scope |
|--------|--------|-------|
| `RevokeAccess { did, access: Read }` | Revoke decryption access to context content | `AccessScope::Both` (retroactive + future) or `AccessScope::Read` (read-only) |
| `RestoreAccess { did, capabilities }` | Restore access, forward-only | Future content only — historical gap permanent |
| `RevokeAccess { did, access: Write }` | Revoke publishing authority | `AccessScope::Both` or `AccessScope::Write` |
| `RotateContentKeys { reason }` | Context-wide key rotation | All members, not identity-targeted |

**Membership/access decoupling.** These actions do NOT remove the target from the context. A member with revoked read access remains a member for governance participation and presence but cannot decrypt content. Member states:

| State | In context | Can read | Can write | Can vote |
|-------|-----------|----------|-----------|----------|
| Full member | Yes | Yes | Yes | Yes |
| Read-only member (write revoked) | Yes | Yes | No | Yes |
| Presence-only member (read + write revoked) | Yes | No | No | No |
| Non-member (removed) | No | No | No | No |

Presence-only members lose `governance:vote` and `governance:propose` capabilities alongside content access. A member who can neither read nor write content should not influence governance decisions about content they cannot see. Read-only members retain governance capabilities — they can still observe content and participate meaningfully in governance.

**Redundant operations.** Revoking access for a member whose access is already revoked (same scope) is a no-op that returns success. Restoring access for a member who was never revoked returns `GovernanceError::NothingToRestore`. Revoking with `Write` scope when a `Both` revocation is already active is a no-op (Both subsumes Write). Revoking with `Both` scope when `Write` is active upgrades to Both.

Content access actions go through the context's governance model (propose/vote/execute). In SingleAdmin contexts, the admin's proposal auto-executes. In multi-admin contexts, the action requires the configured quorum. Tiers 1-2 (identity-to-identity blocking) are unilateral identity-layer operations and do NOT go through governance.

**Content scoping.** Granular content access control (e.g., admin-only channels, per-topic areas) uses child contexts (§5.13) as the scoping mechanism. Each "scope" is a child context with its own keys, governance, and membership. Parent governance controls children via `ParentGovernanceConfig`. Tier 3 governance actions are per-context — submit the action to whichever context (parent or child) it applies to.

**Collection size limits.** Governance actions that append to unbounded collections MUST enforce protocol-level maximums to prevent resource exhaustion. Each collection is cloned into `ContextSnapshot` on every mutation, so unbounded growth has quadratic cost. The following limits are protocol-level constants:

| Collection | Maximum | Rationale |
|-----------|---------|-----------|
| `registered_outlets` | 256 per context | Outlets are heavyweight registrations; 256 exceeds any practical context |
| `outlet_interfaces` | 256 per context | Cross-context interfaces are bilateral agreements; 256 exceeds any practical context |
| `threshold_signers` | 64 per context | Signers participate in quorum; >64 is operationally impractical |
| `suspended_capabilities[did]` | No artificial cap | Naturally bounded by ceiling cardinality — at most one entry per capability per member |
| `read_exclusion_list` | No artificial cap | Naturally bounded by membership count — cannot exclude non-members from CEK wrapping |

Both `suspended_capabilities[did]` and the removed identity's `read_exclusion_list` entry are dropped when the member is removed from the context (§5.6.1 — member removal is a clean teardown), so neither retains entries for non-members.

Implementations MUST return an error (e.g., `LimitExceeded`) when an append would exceed the limit. The error message MUST include the limit value for debuggability.

**String field validation (§9.1A).** User-controlled string fields on governance actions and context metadata are validated at the FFI boundary and at type construction per §9.1A. Specific constraints:

| Field | Location | Max length | Rejects |
|-------|----------|------------|---------|
| `role` / `new_role` | `AddMember`, `ChangeRole` | 256 bytes | Control chars, HTML-special |
| `reason` | `RemoveMember`, `CloseContext`, `BlockAuthor`, `ResetMember`, `RotateContentKeys`, `ProposeContextMigration` | 4096 bytes | Control chars, HTML-special |
| `purpose` | `ApproveSpend` | 4096 bytes | Control chars, HTML-special |
| Context `name` | `PublicMetadata`, `RuntimeMetadata` | 256 bytes | Control chars, HTML-special |
| Context `description` | `PublicMetadata`, `RuntimeMetadata` | 4096 bytes | Control chars, HTML-special |

### 5.9.1 Governance Proposal and Vote Messages

In an encrypted context, a member client submits each governance proposal and each governance vote to its running context as an MLS application message of kind 0x03 (§5.16.5, "Submission"; ADR-031 §8). The messages let members see and approve a proposal; they change no member's rights. Only the Commit that executes the proposal changes rights, and it carries the proposal and a digest of each approving vote in its governance leaf block, and the votes in its `side` (`07-trust-validation-and-capabilities.md` §7.3.1.1). ADR-066 records the decision.

**Message types.** The `InnerEnvelope` `message_type` (`09-security-model.md` §9.5.2) takes two values for governance:

| Value | `MessageType` | Payload |
|-------|---------------|---------|
| `0x06` | `GovernanceProposal` | One proposal record. |
| `0x07` | `GovernanceVote` | A MessagePack array of two items: the 32-byte `proposal_id` as a binary string, then one vote record. |

**Proposal record.** A MessagePack array of six items, or seven for a `CreateChildContext` action, each with the shortest MessagePack header that holds it:

| # | Field | MessagePack type | Content |
|---|-------|------------------|---------|
| 1 | `proposer_did` | string | The proposer's identifier in text form (`03-identity.md` §3.1), 56 bytes. |
| 2 | `action_bytes` | binary | The RFC 8785 canonical JSON of the `GovernanceAction`, at most `MAX_GOVERNANCE_ACTION_BYTES` (8,192) bytes. |
| 3 | `anchor_seq` | unsigned integer | The commit-ordered event-log leaf count the proposer held when it created the proposal (`07-trust-validation-and-capabilities.md` §7.3.1.1). |
| 4 | `expires_epoch` | unsigned integer | The last `governance_epoch` (§5.13.3) whose Commit may execute this proposal. |
| 5 | `leaf_key_hash` | binary, 32 bytes | SHA-256 of the 2,689-byte `signature_key` of the proposer's MLS leaf that signs field 6. |
| 6 | `signature` | binary, at most 4,730 bytes | The leaf key's composite signature (`09-security-model.md` §9.5) over the `GovernanceProposal` preimage of §9.5.2. |
| 7 | `child_params` | binary | Present only for a `CreateChildContext` action: the child's genesis parameters and founding operators, in the form below. SHA-256("SCP-CHILD-MATCH-V1:" ‖ `child_params`) is the action's `match_hash`. |

```text
child_params = BE32(len(c_child)) ‖ c_child ‖ creator (32) ‖ BE32(operator_threshold)
               ‖ BE32(n) ‖ n × (operator (32) ‖ BE8(len(role)) ‖ role) ‖ leaf_operator (32)
```

`c_child` is the RFC 8785 bytes of the child's genesis `ContextParams` (§5.12.3.5). `creator`, `operator_threshold`, each `operator` with its `role`, and `leaf_operator` are the values the child's genesis record will carry (§5.16.6), in its operator order. Each operator's `key_state_head` is absent, because an operator fixes it when it signs the child's genesis record.

A proposal record is at most 4,847 bytes plus the length of `action_bytes`, and, for a `CreateChildContext` action, 5 bytes plus the length of `child_params`: with 8 operators, 64-byte roles and `c_child` of 65,536 bytes, at most 4,847 + 104 + 5 + 66,388 = 71,344 bytes, which one message carries (`09-security-model.md` §9.10.3). In `action_bytes`, a `CreateChildContext`'s `match_hash` is the JSON string of the lowercase hexadecimal of its 32 bytes (§5.12.3.5 general rule 2), so its `action_bytes` are 104 bytes. The `proposal_id` is the `GovernanceProposal ID` hash of §9.5.2 over the context's `context_id`, `proposer_did`, `action_bytes`, `anchor_seq`, and `expires_epoch`. It travels in no proposal record, and every receiver recomputes it. The record carries no time. A running context's engine starts a voting window, `voting_window_secs` long (ADR-031 §5), when it accepts the proposal, and uses it only to decide when to stop waiting for votes; no member's verdict on a Commit reads it. A `SingleAdmin` governance policy carries no `voting_window_secs`, so under it the engine gives a proposal of `ExtendTtl` or `PromoteContext`, the two actions every member approves (§5.10.1), a window of `SINGLE_ADMIN_VOTING_WINDOW_SECS`, 172,800 seconds (`09-security-model.md` §9.18.6).

**Block proposal record.** The Commit that executes a proposal carries it as a block proposal record: a MessagePack array of five items, the proposal record's `proposer_did`, `anchor_seq`, `expires_epoch`, `leaf_key_hash`, and `signature`, in that order and with the same types, each with the shortest MessagePack header that holds it. It omits `action_bytes`, which the Commit's one `GovernanceActionExecuted` leaf carries verbatim, and `child_params`, which no Commit carries (`07-trust-validation-and-capabilities.md` §7.3.1.1), so the action appears once in the Commit. A block proposal record is at most 1 + 58 + 9 + 9 + 34 + 4,733 = 4,844 bytes. Its `signature` is the one the proposal record carries: the `GovernanceProposal` preimage of §9.5.2 covers `proposal_id`, which commits to `action_bytes`, so the signature verifies once the receiver recomputes `proposal_id` from the leaf's `action_bytes`. The `GovernanceProposal` message (`0x06`) keeps the six-item proposal record, so a voter reads the action before it votes.

`MAX_GOVERNANCE_ACTION_BYTES` is 8,192. The executing Commit carries the action once, in its `GovernanceActionExecuted` leaf, and its block holds the block proposal record, the digests of `MAX_GOVERNANCE_APPROVALS` (96) votes, and leaves of up to `MAX_GOVERNANCE_LEAF_BYTES` (15,616 bytes, which holds the leaves of every action whose `action_bytes` pass the checks below) at once (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Why 32,768 bytes and 96 approvals").

**Vote record.** A MessagePack array of five items, each with the shortest MessagePack header that holds it:

| # | Field | MessagePack type | Content |
|---|-------|------------------|---------|
| 1 | `voter_did` | string | The voter's identifier in text form, 56 bytes. |
| 2 | `vote` | unsigned integer | `0` Approve, `1` Reject, `2` Withdraw. |
| 3 | `leaf_key_hash` | binary, 32 bytes | SHA-256 of the 2,689-byte `signature_key` of the voter's MLS leaf that signs field 5. |
| 4 | `expires_epoch` | unsigned integer | The last `governance_epoch` (§5.13.3) whose Commit may carry this vote (`07-trust-validation-and-capabilities.md` §7.3.1.1). |
| 5 | `signature` | binary, at most 4,730 bytes | The leaf key's composite signature (`09-security-model.md` §9.5) over the `SignedVote` preimage of §9.5.2. |

A vote record is at most 1 + 58 + 1 + 34 + 9 + 4,733 = 4,836 bytes. A Commit carries only Approve records, in its `side` (§5.16.5, "Submission"), and its block carries the SHA-256 digest of each; `Reject` and `Withdraw` appear only in vote messages.

**Signatures and the key that verifies them.** The proposer or voter signs with the private key of its own MLS leaf `signature_key`, the leaf key the §9.7.1 KeyPackage attestation (`0xFF03`) binds to its identifier. The vote preimage covers the domain separator, the `context_id`, the `proposal_id` (which commits to the proposer, the full action, `anchor_seq`, and `expires_epoch`), the choice, the voter's identifier, `leaf_key_hash`, and `expires_epoch`. A verifier accepts a proposal or vote signature only under the signer's leaf in the verifier's own ratchet tree whose `signature_key` hashes to `leaf_key_hash` and whose verified `0xFF03` attestation binds `proposer_did` or `voter_did`. Every member processes the same Commits, so every member holds the same tree for an epoch, and no verifier resolves a key over the network for this check.

The leaf key signs the whole §9.5.1 preimage, not the preimage's SHA-256 hash, with the context string `SCP-LEAF-SIGNATURE-V1` (`09-security-model.md` §9.5). The same leaf key also signs MLS content under RFC 9420 `SignWithLabel`, with an empty context string. The composite scheme puts the context string in what both of its parts sign, so a signature of one kind never verifies as the other.

**Re-signing after a key change.** A member whose leaf `signature_key` changes, by its own Update or by a Commit that carries its UpdatePath, sends again each pending proposal it made and each vote it cast and has not withdrawn whose `expires_epoch` has not passed, signed under the new key. A re-signed proposal keeps its `anchor_seq` and its `expires_epoch`, so its `proposal_id` is unchanged. No Commit can carry a signature under a leaf key that is no longer in the tree (`07-trust-validation-and-capabilities.md` §7.3.1.1). **Implementation status.** This rule rests on an Update that rotates the leaf `signature_key`, and no Update rotates it yet: the SDK's Update passes default leaf parameters, which keep the key, so no member's leaf key changes by its own Update.

**Re-sending a proposal to an added member.** A proposal's approval requirement is computed from the state before the executing Commit (`07-trust-validation-and-capabilities.md` §7.3.1.1), so it counts members a Commit added after the proposal was sent: every member for an `ExtendTtl` or `PromoteContext` action, and under `Unanimity` and `Majority` every added member that holds or later receives `GovernanceVote`. An added member cannot decrypt an application message from an epoch before it joined, so without a re-send a pending `Unanimity` proposal could never execute after a voter joined. After processing a Commit that adds a member, the proposer therefore sends again, in the new epoch, every pending proposal it made, in every model, with the same `anchor_seq`, `expires_epoch` and `action_bytes`, so its `proposal_id` is unchanged and every vote already collected for it stays valid. The added member's engine accepts it under the checks below, and the added member can then approve it.

**Withdrawing an approval.** A voter withdraws an approval by sending a `Withdraw` vote message and committing an UpdatePath for its own leaf in the same step. The `Withdraw` message tells the other engines to drop the approval from their tallies; the new leaf key is what stops a Commit from carrying it, because a receiver never sees the `Withdraw` message. **Implementation status.** This withdrawal rests on an UpdatePath that replaces the voter's leaf `signature_key`, and no Update rotates it yet, so a withdrawn approval still matches the voter's leaf and only its `expires_epoch` ends it (`07-trust-validation-and-capabilities.md` §7.3.1.1 "When a carried vote counts").

**Receive path.** A running context, and each member that reads a `GovernanceProposal` or `GovernanceVote` message in its verified chain, hands it to its governance engine, which accepts it only when all of these hold:

1. The `InnerEnvelope` sender, `proposer_did` or `voter_did`, and the identifier that the verified `0xFF03` attestation on the MLS sender leaf binds are one identifier. The identity the MLS credential asserts is never used. A message from a leaf that is not current at the receiver's epoch, which includes a stale leaf, a leaf cut off by a recovery, an abandoned or displaced leaf, and a contested leaf after the Commit that recorded the contest, is attributed to no one, and no proposal, vote or approval it carries counts (`09-security-model.md` §9.7.1, 'Authority from current leaves').
2. `leaf_key_hash` is the SHA-256 of the MLS sender leaf's `signature_key`, and the signature verifies under that key.
3. For a proposal: `action_bytes` is at most `MAX_GOVERNANCE_ACTION_BYTES`, decodes as one `GovernanceAction`, and re-encodes to the same bytes under RFC 8785 with every integer inside the I-JSON range below; every field of the action that holds an identifier, such as `did` or `new_admin`, holds a valid identifier in its 56-byte text form (`03-identity.md` §3.1); for a `SetEconomicPolicy`, its `policy` has a form under the general rules of §5.12.3.5; for a `SetNodeList`, its `sequence` is an integer from 1 to 2^53 − 1 and its `entries` and `bootstrap` meet `09-security-model.md` §9.6.3 "The record"; `anchor_seq` is at most the receiver's commit-ordered leaf count; the proposer holds `GovernancePropose`; the recomputed `proposal_id` is not in the executed-proposal set; and `expires_epoch` is at or after the `governance_epoch` of the message's epoch. For a `CreateChildContext` action, the record carries `child_params`, which decodes canonically with no byte left over; whose `c_child` passes §5.12.3.5's acceptance rule; whose operators, `operator_threshold`, `creator`, `leaf_operator` and roles meet §5.16.6 check 3, with `c_child`'s `roles`; and for which SHA-256("SCP-CHILD-MATCH-V1:" ‖ `child_params`) equals the action's `match_hash`. For every other action, the record holds six items. A member's client signs an Approve vote for a `CreateChildContext` proposal only when its engine accepted that proposal, and so holds `child_params`, from which it reads who creates and runs the child. A member that never received the proposal record holds no `child_params` and approves nothing for it. It still verifies the executing Commit as every member does (`07-trust-validation-and-capabilities.md` §7.3.1.1): `proposal_id` commits to `match_hash` through `action_bytes`, and no check of the Commit reads `child_params`.
4. For a vote: the voter holds `GovernanceVote`, or the proposal is an `ExtendTtl` or `PromoteContext` action and the voter is a member, because every member approves those two actions (§5.10); `expires_epoch` is at or after the `governance_epoch` of the message's epoch. A vote for a proposal the engine does not yet hold meets the first condition only once the proposal arrives.

The engine records an accepted proposal as pending with its local voting window, and an accepted vote against it. A vote for a proposal the engine does not yet hold is kept until the proposal arrives or the group's `governance_epoch` passes the vote's `expires_epoch`, at most `MAX_GOVERNANCE_ORPHAN_VOTES` (256) per context, the oldest dropped first. A later vote from the same voter for the same proposal, later in that sender's MLS order (§9.8.3), replaces the earlier one, and `Withdraw` removes it, except that a `Reject` on an `ExtendTtl` or `PromoteContext` ends the proposal at once (§5.10.1 step 6), so no later vote replaces it. Each accepted message is recorded as a local `ContextEvent` (`GovernanceProposalCreated`, `GovernanceVoteCast`, or `GovernanceVoteWithdrawn`), never as a canonical leaf. A running context's tally of these messages tells it when an action is executable (§5.16.2 item 5). No member executes an action, and no tally decides a member's verdict on a Commit, which the Commit's contents alone decide.

**The I-JSON bound on `action_bytes`.** RFC 8785 canonical JSON is defined over I-JSON (RFC 7493), which limits every number to an IEEE 754 double. An integer beyond 2^53 has no unique double, so two actions that differ only in such an integer can canonicalize to one byte string and share one `proposal_id`, and an approval for one would execute the other. Every integer in a `GovernanceAction` MUST therefore lie in the range −(2^53 − 1) to 2^53 − 1, and a proposer and every receiver reject an action that holds one outside it. The implementation enforces this bound in `governance::wire::encode_action` and `decode_action` (`crates/scp-protocol/src/context/governance/wire.rs`), the only producers of the `ActionBytes` that a proposal record and every V2 preimage take.

**The identifier form in `action_bytes`.** Every identifier a `GovernanceAction` holds is the 56-byte text form of `03-identity.md` §3.1 (check 3 above). The `GovernanceActionExecuted` leaf repeats the action's subject as `target_did`, and the leaf bound of `07-trust-validation-and-capabilities.md` §7.3.1.1 assumes 56 bytes for it, so an action holding a longer string would be approved and then fail to fit its Commit; an action naming no valid identifier names no member it can execute against. A proposer's engine and every receiver of the executing Commit (§7.3.1.1 step 1.3) reject such an action.

## 5.10 Context TTL (Time-to-Live)

Contexts gain an optional time-to-live — a declared lifespan after which the context closes automatically. TTL is set at creation and visible in context metadata (visible before opt-in).

When TTL expires:

- Context is closed. Its context leaf authors the TTL-close Commit, which changes no membership and carries one `ContextExpired` leaf (§5.16.3; `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6, "With a TTL close"). Every member accepts that Commit at the position its chain carries it, and reads no clock for that verdict, so it accepts the close on its operators' record signatures (§5.16.5).
- **No clock decides a verdict or a merge.** A member's client verifies and merges every item of its chain in chain order, whatever its own clock reads. Its clock decides only what it submits and signs, and when it applies its memory scope. A closing Commit is the TTL-close Commit or the executing Commit of a `CloseContext`.
- **A running context's schedule.** Once its own clock passes `ttl_deadline` minus 300 seconds, a running context executes no `ExtendTtl` or `PromoteContext`, sends no saga Prepare, and answers each Prepare with Abort. Once its own clock reads `ttl_deadline`, it appends its TTL-close Commit as its next Commit, or, when a host-change or move record lies after its last Commit, as the Commit after the Replacement that §5.16.3 "Replacement" requires first.
- **Past the deadline.** While its own clock lies more than 300 seconds (`09-security-model.md` §9.14) past the `ttl_deadline` of its verified state, a member's client submits nothing and signs no approval, and keeps verifying and merging. When it holds no `ExtendTtl` or `PromoteContext` approval it signed whose `expires_epoch` is at or after the `governance_epoch` of its verified state, it applies its memory scope (§5.11) then, without waiting for a closing Commit. No Commit can extend or promote the context while it is a member, because each needs its approval (`07-trust-validation-and-capabilities.md` §7.3.1.1, "When an action is executable"; "Extension mechanics" below). A client that holds such an approval keeps its keys until it merges that extension or promotion, a closing Commit, or a Commit after which the approval has expired, and raises a local `TtlCloseWithheld` notification while it waits. A merged `ExtendTtl` or `PromoteContext` changes the deadline, and the client acts again once its clock no longer lies past it. A Summary-scope client applies its memory scope here as after a close (below).
- **After a closing Commit.** A member's client that merges a closing Commit submits nothing except a message "After a close" admits, signs no approval, publishes a head record (§5.16.7, "Heads"), posts a close notice (§5.16.7, "Close notice"), and applies its memory scope (§5.11) at these times. Ephemeral after a TTL close: once its own clock reads at least `ttl_deadline` minus 300 seconds; when it merges the close earlier than that by its own clock, it raises a local `EarlyTtlClose` notification and keeps its keys until then. Ephemeral after a `CloseContext`: at once. Summary: when the summary lifecycle of §5.11 ends, and after a TTL close not before its own clock reads `ttl_deadline` minus 300 seconds. Before it merges a closing Commit, a member applies its memory scope only as "Past the deadline" states.
- **What an early close costs.** An operator set that closes a context early ends service from that position, and destroys no member's content before `ttl_deadline` minus 300 seconds by that member's clock. No member can prove an early close, because the close carries no time a member can check; the close's record signatures attribute it to the operator set.
- **After a close.** After a closing Commit at position c, a running context appends only two kinds of item. First, phase records (§5.16.3) that end a saga whose Prepare or Prepared record its chain holds at or before c: as a target, Committed after its own Prepared, or Abort when it has not sent Prepared; as a caller, Abort. Second, in a Summary-scope context, application messages that members send in the close epoch for the summary lifecycle (§5.11), at most one per leaf of the close epoch's tree. It refuses every other submission with reason 14, and every member treats any other item after c, and any application message beyond one per leaf, as an invalid item (§5.16.7 check 4).
- Encryption keys can be destroyed per the context's memory scope (§5.11), making content physically unreadable.
- **Durable data persists.** The context's existence, its metadata, its participants, and participation record contributions survive. Context is durable data — the interaction inside may be ephemeral, but the fact of the interaction is permanent.

TTL is useful beyond bilateral messaging. Time-boxed brainstorming sessions. Pop-up events. Temporary project groups. Scheduled context expiry for data hygiene. The extension is general-purpose.

**Deadline base.** A context's TTL deadline is the `ttl_deadline` of its governance state, in Unix seconds (`07-trust-validation-and-capabilities.md` §7.3.1.1). Creation sets it to the creation timestamp plus `ttl`, each `TTLExtended` leaf sets it to the leaf's `new_deadline_unix` (§5.10.1), and the `GovernanceActionExecuted` leaf of a `PromoteContext` action removes it. Every member that holds the context's MLS group reads the creation timestamp from the `creation_timestamp_secs` field of the context's `0xFF02` extension (§5.13.3 rule 9), and `ttl` from its `ttl_secs` field (§5.13.3 rule 10). Rule 9 states the base a member uses after importing or restoring a snapshot that carries no group. The context's **latest TTL leaf** is its latest `TtlExtended` leaf or `GovernanceActionExecuted` leaf of a `PromoteContext` action. A promotion leaves no TTL to extend, so no `TtlExtended` leaf follows one. Every member derives the deadline from that one leaf: none after a promotion, the leaf's `new_deadline_unix` after an extension, and the creation timestamp plus `ttl` when there is neither. No member prunes its latest TTL leaf (ADR-030 §5, as ADR-066 amends it), so a member that pruned and restarted and a member that processed every Commit hold the same deadline. A member that rebuilds from a checkpoint obtains the latest TTL leaf at or before the checkpoint it adopts, and rejects that checkpoint's `ContextStateSnapshot` unless the `ttl_deadline` member of its `governance_state` equals the deadline that leaf gives, or the creation timestamp plus `ttl` when there is none. The checkpoint quorum, which under `SingleAdmin` is the admin alone, therefore cannot extend the TTL or remove it for a rebuilt member: only a Commit that every member approved can.

**Extension mechanics.** TTL is set at creation. A context's TTL cannot be extended unilaterally. Extension requires a signed approval from every current member, in every governance model, carried in the Commit that executes it (§5.10.1). This prevents one party from unilaterally extending an interaction the other expected to be ephemeral. An expired TTL is final — if participants want to continue, they create a new context (which may reference the closed one for continuity).

**Promotion policy.** Contexts with a TTL also declare a **promotion policy** at creation — whether the context can transition from ephemeral to persistent. The policy is immutable (locked at creation). Two policies:

- **`no_promotion`** (default for ephemeral templates): Context expires per TTL. To continue, create a new context referencing the closed one. Cleanest security model — separate context IDs, separate key material, clear event log boundary.
- **`promotable`**: Context can be promoted to persistent via governance. On promotion, the TTL is removed, `PromoteContext` sets `memory_scope` to `Full` from any value, `Ephemeral` and `Summary` included, and the existing event log and key material are kept. Promotion requires consent from **all current members** (not just governance approval) because promotion changes the opt-in contract. Each member consents by an approval the executing Commit carries, as for an extension (§5.10.1). Every receiver of the executing Commit rejects a `PromoteContext` in a `no_promotion` context or in a context whose TTL deadline is none (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6). It reads the promotion policy from the `promotion_policy` field of the context's committed `0xFF02` extension (§5.13.3 rule 10), which no Commit changes (rule 11).

The promotion policy is visible in context metadata (§5.7) before opt-in.

**Interaction with governance.** Governance actions on a TTL'd context follow the same rules as any context — but the TTL acts as a hard upper bound. A governance proposal to extend TTL is valid and follows the context's governance model, but the extension requires explicit consent from all current members (not just governance approval) because TTL was part of the original opt-in contract.

**Member cap.** A context with a TTL has at most 96 members, whether or not they hold `governance:vote`, because `ExtendTtl` and `PromoteContext` need an approval from every current member and one Commit carries at most `MAX_GOVERNANCE_APPROVALS` (96) approvals (§5.9 invariant 4). Context creation, the proposer's engine for every action that adds a member, and every receiver of the executing Commit enforce it. Alec ruled on 2026-10-18 for this rule. He picked the option "Every member", which read: "Keep the spec's rule. Members joined expecting the context to expire, so none of them can have it extended or made permanent without their approval. The cost: every context with a TTL is limited to 96 members, including members who have no vote." A promoted context has no TTL, so the cap no longer applies to it.

**Key destruction on expiry.** When TTL expires, key destruction follows the memory scope (§5.11). The destruction protocol includes platform-attested verification where available — see §9.15 for the ephemeral key destruction verification mechanism.

### 5.10.1 TTL Extension Governance Protocol

TTL extension is a governance action that every current member approves:

1. **Proposal.** An admin submits a `ProposeTTLExtension` governance proposal:
   ```
   ProposeTTLExtension {
     additional_secs: u64,      // Duration in seconds to add to the current TTL
     reason: String,            // Human-readable justification
   }
   ```
2. **Approval by every member.** The proposal is an `ExtendTtl` governance action (§5.9.1). Every current member approves it with a §5.9.1 vote, whether or not it holds `governance:vote`, and the Commit that executes it carries an approval from every member of the context's membership before that Commit, in every governance model, `Threshold` included (`07-trust-validation-and-capabilities.md` §7.3.1.1, the approvals table). Those approvals include every approval the model would otherwise require, so no separate governance approval precedes them. Alec ruled on 2026-10-18 that every member approves (ADR-066 decision 15).
3. **The approval is the consent.** A member consents by sending an `Approve` vote. The `TTLExtensionConsent` application message, which collected consent apart from the governance approval, is retired, because no receiver of the executing Commit could read it.
4. **No consent deadline.** A member that does not approve is absent from the Commit, so the extension cannot execute, and no member's silence counts as consent. Each approval counts only while the Commit's sending epoch is at most the vote's `expires_epoch`, and a member withdraws one by replacing its leaf key (§5.9.1); every receiver checks both from the Commit and its own ratchet tree. The earlier 24-hour consent deadline is retired, because it read a clock no receiver may read.
5. **Activation.** The executing Commit carries the `TTLExtended` leaf (`TtlExtended` in the event-type registry). Every receiver derives each of its fields: `old_deadline_unix` is its `ttl_deadline` before the Commit, `new_deadline_unix` is that deadline plus `additional_secs`, `proposal_id` is the one it recomputed, and `consenting_members` is the identifiers of the carried approvals, which name every member (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6). It rejects a Commit whose leaf differs, and sets its `ttl_deadline` to `new_deadline_unix`.
6. **No rejection record.** An extension that never gathers every member's approval never executes, and no Commit or leaf records it; a running context's engine marks the proposal `Expired` when its voting window ends (§5.9.1; under `SingleAdmin`, `SINGLE_ADMIN_VOTING_WINDOW_SECS`). A `Reject` vote from any member ends the proposal at once as rejected, as a single rejection does under `Unanimity` (ADR-031 §4d); trying again takes a new proposal. No Commit carries a `TTLExtensionRejected` leaf.

**Two-member contexts.** A two-member context follows the same rule: the executing Commit carries both members' approvals, the proposer's included. The earlier shortcut, a direct `TTLExtensionConsent` exchange with no proposal, is retired, because a receiver decides from the Commit alone.

**Leaf convergence.** The `TTLExtended` leaf must be byte-identical across every member that records it, or their event-log Merkle roots diverge. Every receiver derives and checks every field but `timestamp`, and appends the bytes the Commit carries, so every member holds the same leaf. `old_deadline_unix` reads the `ttl_deadline` of the governance state, which every member derives from its latest TTL leaf, a leaf no member prunes, so a member rebuilt from a checkpoint and a live member that pruned derive the same value. The deadline is always read from `new_deadline_unix`, never from the leaf's `timestamp` (ADR-049 §9, the single-source TTL-deadline invariant, as ADR-066 amends it).

## 5.11 Memory Scope

Contexts gain a declared memory scope — what happens to the context's data when it closes or expires. Memory scope is set at creation and visible in context metadata (visible before opt-in).

Three scopes:

**Ephemeral.** Each member's client destroys its context encryption keys on close. When a running context destroys its storage key and epoch secrets is open (`00-open-questions.md`, 'Deleting a closed context's stored content'), so until that is settled, ciphertext a running context stored stays readable by that running context after close. A member's copy is physically unreadable (its keys destroyed), and nodes delete ciphertext only once that question is settled (below). Durable metadata persists: who participated, when, the declared purpose, participation contributions (participation counts, outlet invocations), and discovery provenance. An agent's local orchestration (above the protocol boundary) may retain information from the interaction, but any data the agent subsequently uses elsewhere carries provenance at the protocol level: "sourced from closed ephemeral context."

Node deletion is best-effort — nodes are untrusted infrastructure and cannot be forced to delete. Defense in depth: even if a node retains the encrypted blobs, the keys are destroyed and the data is unreadable. Node compliance with deletion requests is tracked as part of node reliability scoring (§9.9.2) — nodes that retain data they were asked to delete are scored lower and deprioritized for future context creation.

**Node deletion request format.** The SDK issues deletion requests to all nodes that store blobs for the closing context. The request uses the node protocol's existing `DELETE /blobs` endpoint (§10.4):

```
EphemeralDeletionRequest {
  routing_id:   [u8; 32],        // SHA-256(context_id) or HKDF-derived routing ID
  requester_did: Identifier,     // the member requesting deletion
  context_close_proof: {
    context_id:  ContextId,
    close_event_hash: [u8; 32],  // Hash of the ContextClosed event in the Merkle log
    merkle_root: [u8; 32],       // Current Merkle root of the context's event log
  },
  signature:    ScpSignature, // Signed by the requester's #active key
}
```

A node checks no close proof and no membership, because it reads none of a context's data (§5.16.1), so a node that honors a request on its signature alone deletes a live context's blobs for any identity that knows its routing ID. Who may delete a context's stored blobs is open (`00-open-questions.md`, "Deleting a closed context's stored content"). Until it is settled, a node deletes no blobs on an `EphemeralDeletionRequest`, and an SDK sends none. Once it is settled, nodes SHOULD process deletion requests within 60 seconds, and the node responds with a `DeletionAcknowledgement` containing the count of blobs deleted. The SDK retries failed deletion requests with exponential backoff (initial 5s, max 300s, 5 retries) and records node compliance for reliability scoring.

**Summary.** Context produces a structured summary on close. Full content is destroyed (keys destroyed as with ephemeral). The summary persists with full provenance. Both parties can verify the summary against the event log before keys are destroyed. The summary format is defined by the context (via outlets or governance), not by the protocol — the protocol provides the lifecycle hooks (pre-close summary generation, verification window, key destruction) but does not prescribe summary content. A Summary-scope member's client runs this lifecycle after a closing Commit, in that Commit's epoch (§5.10, "After a close"). Each leaf of the close epoch's tree sends at most one application message after the closing Commit, a summary or a `SummaryDisputed`. A member's client destroys its keys when the lifecycle ends, and after a TTL close not before its own clock reads `ttl_deadline` minus 300 seconds. When the lifecycle ends, and how a dispute is resolved after a close, is open (`00-open-questions.md`, "Governed changes that take effect when a clock period ends"); until that is settled, a Summary-scope member keeps its keys after a close.

The **verification window** is the period between summary generation and key destruction during which members can verify the summary against the full event log. The verification window duration is 300 seconds (5 minutes). During this window: (a) the summary is published as a signed MLS application message, (b) all members can read the full event log and compare it against the summary, (c) any member can raise a `SummaryDisputed` event if the summary is inaccurate, (d) after 300 seconds with no dispute, key destruction proceeds automatically. If a dispute is raised, key destruction is paused until the dispute is resolved through governance. Disputes that are not resolved within 24 hours result in key destruction proceeding anyway — the 24-hour limit prevents indefinite postponement of an ephemeral context's destruction guarantee.

**Full.** Standard behavior. Context persists indefinitely. No memory restrictions. Content remains accessible to members. This is the default when no memory scope is specified.

**Broadcast context memory scope.** Broadcast contexts support `Full` memory scope only. Ephemeral and Summary scopes require MLS group state destruction for forward secrecy guarantees — a broadcast context encrypts its content under per-author broadcast keys outside MLS, and only its authors group holds MLS group state (§5.14.13). Broadcast key destruction on context close is still performed, but without MLS epoch-based forward secrecy, the security properties of Ephemeral/Summary are weaker. Broadcast-specific ephemeral semantics would require a separate forward secrecy mechanism independent of MLS — this is a non-trivial protocol extension. The current restriction to Full scope is a security-conservative design choice, not a deferral: weakening the ephemeral guarantee by offering it without forward secrecy would be worse than not offering it.

**The Moltbook defense.** Memory scope + provenance tagging (§7.7) prevents time-shifted prompt injection — the attack pattern where malicious payloads are planted in one interaction and activate in a later interaction:

- Ephemeral contexts destroy the source material at the protocol level
- Any data that survives (in agent local memory above the protocol boundary) carries provenance when reintroduced to the protocol: "this came from context X with agent Y"
- Other participants see the provenance and evaluate accordingly
- Fragmented payloads can't reassemble undetected across interactions because each fragment's origin is traceable

**Enforcement honesty.** The protocol enforces memory scope through cryptographic key destruction — specifically, MLS group state destruction (tree secrets, all epoch key schedules, application key material). This is verifiable and absolute for protocol-level data. Platform-attested destruction (§9.15) provides hardware-backed evidence that keys were deleted where available, and §9.15 grants that evidence its High-confidence rating only when a verification of the platform attestation proof returns a pass — a member's written `hardwareBacked` claim rates as software-only on its own. However, the protocol cannot enforce memory scope above the protocol boundary. An agent's underlying model may retain information from an ephemeral interaction in its own memory. The spec is explicitly honest about this limitation: ephemeral memory scope destroys the protocol-level record and makes reproduction unverifiable, but does not guarantee the agent has forgotten. The absence of provenance on information an agent produces from memory is itself a signal — "this data has no verified origin." Participants in other contexts can evaluate unprovenanced information accordingly.

## 5.11A Context Migration

When a context with an `immutable` ceiling policy (§5.3) needs capabilities beyond its ceiling, or when any context needs to transition to fundamentally different parameters (different governance model, different mode), the protocol path is migration: create a new context and coordinate member transition. Migration is a governance-initiated, member-consented protocol — not an automatic operation.

### 5.11A.1 Migration Initiation

Migration is initiated through a governance proposal of type `ProposeContextMigration`:

```
ProposeContextMigration {
    new_context_params: ContextParams,   // Parameters for the destination context
    reason: String,                       // Human-readable migration rationale
    grace_period: Duration,               // Read-only period for old context (RECOMMENDED: 7 days)
    auto_invite: bool,                    // Whether to bulk-invite all current members
}
```

The proposal follows the context's governance model (§5.9) — SingleAdmin auto-executes, Threshold/Majority/Unanimity require the configured quorum. Migration proposals are logged in the event log.

### 5.11A.2 Destination Context Creation

On proposal approval, the initiating admin creates a new context with the specified `new_context_params`. The destination context:

- Is a fully independent context with its own context ID, MLS group (or broadcast keys), event log, and key material.
- MAY have the same parameters as the source (e.g., same governance model, same roles) or different parameters (expanded ceiling, different governance, different mode).
- Includes a `migration_source` field in its metadata: the source context ID and the governance proposal ID that authorized the migration. This provides provenance for why the destination exists.
- Does NOT inherit the source context's event log, message history, or key material. The destination starts fresh. This is a deliberate security property: new key material means the destination has clean forward secrecy boundaries.

### 5.11A.3 Member Migration

If `auto_invite` is true, the initiating admin sends bulk invitations to all current members of the source context. Members accept or decline individually — migration does not force membership transfer.

**Notification.** All source context members receive a `ContextMigrationProposed` event containing the destination context ID, the migration reason, the grace period, and the new context parameters. This allows members to evaluate the destination before accepting.

**No automatic transfer.** Members are never automatically moved. Each member must individually accept the invitation and join the destination context through the standard join flow. This preserves the opt-in contract: the destination context may have different parameters (expanded ceiling, different governance), and members must consent to those parameters.

### 5.11A.4 Grace Period

After migration is approved, the source context enters a **read-only grace period**:

- **Duration:** Configurable in the proposal. RECOMMENDED default: 7 days.
- **Read-only semantics:** No new messages, outlet invocations, or governance actions (except `ProposeContextMigration` cancellation) are accepted. Members can still read existing content and retrieve history.
- **Purpose:** Gives all members time to discover the migration, evaluate the destination, join if desired, and retrieve any data they need from the source.
- **Event log entry:** `ContextMigrationStarted { destination_id, grace_period_end }` is emitted when the grace period begins.

### 5.11A.5 Source Context Tombstoning

After the grace period expires:

- The source context is **tombstoned** — permanently closed with a `ContextTombstoned { destination_id, migration_proposal_id }` event log entry. A tombstoning is a Commit that a context leaf would author when `grace_period_end` passes. Whether it takes effect at a Commit, and how a member accepts it without a clock, is open (`00-open-questions.md`, "Governed changes that take effect when a clock period ends"). Until that is settled, no running context tombstones a context.
- A tombstoned context is closed (no new actions) and carries a permanent pointer to the destination context ID in its metadata. Any identity that resolves the source context's metadata sees the migration destination.
- Key destruction follows the source context's memory scope (§5.11). A context with `Full` memory scope retains readable history after tombstoning. A context with `Ephemeral` scope destroys keys on tombstoning.
- The tombstone record is published to the source context's `metadata_routing_id` so that late-arriving prospective members discover the migration.

### 5.11A.6 Message History

Message history is NOT transferred during migration. The destination context starts with an empty event log. This is intentional:

- **Cryptographic boundary.** The source context's messages are encrypted with the source's MLS group keys (or broadcast keys). Transferring history would require either re-encrypting all messages with the destination's keys (expensive, breaks forward secrecy properties) or sharing source key material with the destination (security violation).
- **Clean provenance.** The destination context's provenance chain starts fresh. Any data brought forward by members carries its own provenance ("sourced from context X").
- **Source remains readable.** During the grace period (and after, if memory scope is `Full`), members can still read the source context's history. The source is not deleted — it is tombstoned.

### 5.11A.7 Migration and Child Contexts

If the source context has child contexts (§5.13):

- Children are NOT automatically migrated. Each child's `on_sever` configuration (§5.13.4) governs what happens when the source context tombstones (which is equivalent to a parent close from the child's perspective). Until `00-open-questions.md` "Changes a parent forces on a child context" is settled, a tombstoning applies no `on_sever` outcome to a child.
- If the destination context should parent the same children, new child contexts must be created with the destination as parent. The source context's children and the destination context's children are independent.
- The migration proposal SHOULD document the intended child context disposition for operational clarity.

## 5.12 Context Templates and Lightweight Creation

Context creation requires specifying a ceiling, roles, governance model, memory scope, TTL, and outlets. For durable, bespoke contexts this is appropriate — the creator is designing a space. But contexts must also be cheap and disposable. If "spin up a quick context" requires manual configuration of six parameters, agents will route around the protocol for lightweight coordination. Context templates solve this.

### 5.12.1 Well-Known Templates

The protocol defines a set of well-known templates — named parameter bundles with fixed, predictable configurations. Templates are protocol-level identifiers, not SDK convenience wrappers. Both the creator and the joining party recognize the template ID and know exactly what it means without inspecting individual parameters.

A template's `roles` line names the built-in roles its members hold; the template's `c` lists no built-in role in `roles` (§5.12.3.5). A template fixes every member of `c` except two that the creator supplies: `epoch_retention`, and `context_metadata_key`, which the creator draws (§5.12.3). Each member a block below does not list holds its §5.12.3.5 empty value or §9.18.B default: `outlet_registration_policy` `{"rules":[]}`, `extensions`, `parents`, `participation_requirements`, `capability_requirements` and `consequence_rules` `[]`, `predecessor_root` `null`, and every streaming member its §9.18.B default.

```
Template: "scp:template/bilateral-ephemeral"
  ceiling:     [messages:read, messages:write, member:ban]
  roles:       [admin (creator), member (joiner)]
  governance:  single-admin
  memory_scope: ephemeral
  ttl:         required (creator sets duration, no default — forces intentionality)
  outlets:       none
  metadata_visibility: { member_count: MemberOnly, context_age: MemberOnly, creator_identity: MemberOnly, name: PreJoin, description: MemberOnly, economic_policy: MemberOnly, outlet_interface_count: MemberOnly, child_context_info: MemberOnly }

Template: "scp:template/bilateral-persistent"
  ceiling:     [messages:read, messages:write, member:ban]
  roles:       [admin (creator), member (joiner)]
  governance:  single-admin
  memory_scope: full
  ttl:         none
  outlets:       none
  metadata_visibility: { member_count: MemberOnly, context_age: MemberOnly, creator_identity: MemberOnly, name: PreJoin, description: MemberOnly, economic_policy: MemberOnly, outlet_interface_count: MemberOnly, child_context_info: MemberOnly }

Template: "scp:template/coordination"
  ceiling:     [messages:read, messages:write, outlet:query:*, outlet:call:*, member:ban]
  roles:       [admin (creator), member (joiner)]
  governance:  single-admin
  memory_scope: summary
  ttl:         required (creator sets duration)
  outlets:       creator-defined at creation
  metadata_visibility: { member_count: MemberOnly, context_age: MemberOnly, creator_identity: MemberOnly, name: PreJoin, description: MemberOnly, economic_policy: MemberOnly, outlet_interface_count: MemberOnly, child_context_info: MemberOnly }

Template: "scp:template/group-discussion"
  ceiling:     [messages:read, messages:write, member:invite, member:ban]
  roles:       [admin, member, observer]
  governance:  single-admin
  memory_scope: full
  ttl:         optional
  outlets:       none
  metadata_visibility: { member_count: PreJoin, context_age: MemberOnly, creator_identity: PreJoin, name: PreJoin, description: PreJoin, economic_policy: MemberOnly, outlet_interface_count: MemberOnly, child_context_info: MemberOnly }

Template: "scp:template/public-broadcast"
  mode:          Broadcast
  ceiling:       [messages:read, messages:write, outlet:register, outlet:query:*, outlet:call:*, member:invite, role:assign, context:close]
  roles:         [admin (creator), author (joiner)]
  subscribers:   hold no role; messages:read on identity-authenticated registration (§5.14.4)
  governance:    single-admin
  memory_scope:  full
  ttl:           optional
  metadata_visibility: all PreJoin
  projection_policy: { default_rule: Public, overrides: [] }

Template: "scp:template/gated-broadcast"
  mode:          Broadcast
  ceiling:       [messages:read, messages:write, outlet:register, outlet:query:*, outlet:call:*, member:invite, role:assign, context:close]
  roles:         [admin (creator), author (joiner)]
  subscribers:   hold no role; messages:read by an admin-issued UCAN (§5.14.4)
  governance:    single-admin
  memory_scope:  full
  ttl:           optional
  metadata_visibility: { member_count: MemberOnly, all others: PreJoin }
  projection_policy: { default_rule: Gated, overrides: [] }

Template: "scp:template/outlet-interface"
  ceiling:       [messages:read, messages:write, outlet:register, outlet:query:*, outlet:call:*, member:ban]
  roles:         [admin (creator), member (joiner)]
  governance:    single-admin
  memory_scope:  full
  ttl:           optional
  outlets:         creator-defined at creation
  metadata_visibility: all PreJoin

Template: "scp:template/paid-service"
  ceiling:       [messages:read, messages:write, outlet:register, outlet:query:*, outlet:call:*, member:ban]
  ceiling_policy: immutable
  roles:         [admin (creator), member (joiner)]
  governance:    single-admin
  memory_scope:  full (receipts are provenance)
  economic_policy: required — per_outlet_call must be set at creation
  extends:       scp:template/outlet-interface
  ttl:           optional
  metadata_visibility: { economic_policy: PreJoin, member_count: MemberOnly, all others: PreJoin }

Template: "scp:template/paid-broadcast"
  mode:          Broadcast
  ceiling:       [messages:read, messages:write, member:invite, role:assign, context:close]
  ceiling_policy: immutable
  roles:         [admin (creator), author (joiner)]
  subscribers:   hold no role; messages:read by an admin-issued UCAN, granted after payment verification (§5.14.4)
  governance:    single-admin
  memory_scope:  full
  economic_policy: required — per_period must be set at creation
  extends:       scp:template/gated-broadcast
  ttl:           optional
  metadata_visibility: { member_count: MemberOnly, economic_policy: PreJoin, all others: PreJoin }
  projection_policy: { default_rule: Gated, overrides: [] }
```

The ONLY difference between `public-broadcast` and `gated-broadcast` is whether a subscriber's `messages:read` is auto-granted (identity-authenticated, following the context reader-tier pattern §6.2.2B [no such section]) or requires an explicit admin-issued UCAN (like encrypted context membership). The template ID expresses the open/gated distinction, and no enum type expresses it. In each broadcast template the creator holds `admin`, whose capabilities are the template's ceiling, so the creator can add an author, assign a role and close the context.

Templates are not extensible by users — they are protocol constants. A template ID is a commitment: "this context has exactly these properties." If you need something a template doesn't cover, use explicit `ContextParams`. Templates and explicit params are equally valid; templates are just the fast path for common cases.

**Template in metadata.** When a context is created from a template, the template ID appears in context metadata (§5.7). This means the joining party sees `template: "scp:template/bilateral-ephemeral", ttl: 300s` instead of evaluating six independent parameters. Template-based evaluation is a single check: "do I accept this template from this identity at this TTL?"

### 5.12.2 Auto-Accept Policies

Agents MAY configure policies for automatic context acceptance — rules that allow the SDK to join contexts without human-in-the-loop confirmation. Auto-accept policies are local to the agent (never shared with the network) and evaluated entirely in the SDK.

Policy structure:

```
AutoAcceptPolicy {
  template:        TemplateID          // Which template(s) to auto-accept
  from:            TrustRequirement    // Who can trigger auto-accept
  max_ttl:         Duration?           // Maximum TTL to accept (optional cap)
  rate_limit:      Rate?               // Max auto-accepts per time window
}

TrustRequirement:
  | known_did(list)   // explicit operator allowlist — the only auto-accept trigger
```

> **Provenance (spec leads code, 2026-06-24).** The reference implementation's `TrustRequirement` (`scp-protocol` `context::policy`) currently still carries `Any` (accept from *any* identity) and `SharedContext` (co-membership) variants alongside the allowlist (`Explicit(Vec<Identifier>)`), and never implemented the prior `discovery_context` arm — a spec/code divergence predating this change. The allowlist (`Explicit(Vec<Identifier>)`, **renamed to `KnownDid` to match the spec's `known_did`** in the downstream code-correctness PR) is the sole surviving auto-accept trigger; `Any` and `SharedContext` are removed in the downstream code-correctness PR at the `scp-protocol` `context::policy` enum (+ `invitation.rs` `satisfies_trust`) — the single trust-policy evaluation site in the engine. Removing `Any` — a silent accept-from-*any*-identity **option** (it is an opt-in misconfiguration, not a system default — the system default is no-policy ⇒ prompt) — is a security fix. No code is changed in this spec-only change.

Example policy: "Auto-accept `bilateral-ephemeral` contexts from any identity on my allowlist, if TTL ≤ 10 minutes, at most 5 per hour."

**Security properties:**
- Policies never auto-accept contexts with outlet-invocation capabilities (ceiling containing `outlet:query:*` or `outlet:call:*`). Outlet access always requires explicit confirmation. This is non-overridable.
- Rate limiting prevents a compromised contact from flooding auto-accepts.
- **Auto-accept is allowlist-only.** The sole auto-accept trigger is an identity on the operator's explicit `known_did` allowlist. Co-membership in a shared context and registration/discoverability in an open registry are **NOT** trust signals and never trigger auto-accept: inferring trust from either is unsound, and discovery is how strangers *reach* you, not whom you auto-trust (consistent with §09's "from a known identity"). The allowlist has **no self-clear path** — the candidate cannot add itself to the evaluating party's allowlist; allowlist membership is set by the evaluator, not the candidate.
- **The allowlist entry alone never auto-accepts: the evaluator MUST read the candidate's `ContinuityStanding` first** (`09-security-model.md` §9.11). It holds a resolution of the candidate's key-event log that is fresh under `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` (`09-security-model.md` §9.18.7) and applies §9.11's gate list, which states every standing that withholds an auto-accept; where that resolution fails or the list withholds the act, it MUST route the request to the manual path, surfacing the standing and its reason. This entry names no standing value. **The identifier is what an allowlist entry names and the identifier never changes**, so an entry keeps matching after a `RootRecovery` replaced the root behind it, and the standing check is the gate a rename used to supply. The `09-security-model.md` §9.10.7 privacy cache never satisfies the resolution, whose retention runs to 7 days for an inactive contact.
- **No-default auto-accept (normative).** There is **NO** default auto-accept policy. Absent an explicit, human-configured `AutoAcceptPolicy`, every invitation prompts the human (default-deny).
- Auto-accept policies are enforced in the SDK, not the protocol. The protocol sees a normal context join. The policy just determines whether the SDK prompts the human or acts autonomously.

**No auto-accept for outlet-bearing contexts.** This is a hard rule, not a default. Any context whose ceiling includes `outlet:query:*`, `outlet:call:*`, `outlet:query:{outlet_id}`, `outlet:call:{outlet_id}`, or any outlet-related capability requires explicit human or agent confirmation regardless of auto-accept policies. The rationale: outlet access is the capability that enables cross-context data flow (§6.2). Auto-accepting it would silently expand the agent's cross-context attack surface.

**No auto-accept for paid contexts.** This is a hard rule, not a default. Any context with an `EconomicPolicy` requiring payment (non-empty `CostSchedule`) requires explicit confirmation regardless of auto-accept policies. Agents never silently incur costs. See §19.3.

### 5.12.3 SDK Convenience Surface

The SDK provides template-based creation as the primary context creation path, with explicit `ContextParams` as the advanced path. For a genesis record that names one operator and needs no other party's consent, template-based creation is a single call that builds that record, has that operator sign it, and starts its running context in a node on a computer (§5.16.2, "Start"). A standing pair that `id_hi` builds also needs `id_lo`'s consent before it starts (§5.15.8), and how that consent travels is undefined (`00-open-questions.md`, "Creation API for a multi-operator genesis"). How creation collects signatures for a genesis record that names more than one operator is open (`00-open-questions.md`, "Creation API for a multi-operator genesis"); until it is settled, no `create_context` call founds a context whose genesis record names more than one operator, because the exchange that gathers their signatures is undefined.

```
// Primary path: template-based creation
sdk.create_context(
  template: "bilateral-ephemeral",
  peer: bob_did,                      // For bilateral templates
  ttl: Duration::minutes(5)
) → ContextHandle

// Equivalent explicit path (same result, more configuration)
sdk.create_context(params: ContextParams {
  ceiling: [messages:read, messages:write],
  roles: [admin, member],
  governance: SingleAdmin,
  memory_scope: Ephemeral,
  ttl: Duration::minutes(5),
  epoch_retention: 8,                 // Required, no default (§5.16.2 item 11)
  outlets: [],
  template_id: None,                  // No template — custom params
}) → ContextHandle
```

`ContextParams` carries `epoch_retention`, a required u32 of at least 1 that counts the epochs a running context and its members keep (§5.16.2 item 11). It carries `context_metadata_key`, 32 random bytes its creator draws for the metadata routing ID (`09-security-model.md` §9.10.4.B), so `params_hash` commits that key and every operator's genesis signature authenticates it. A successor's genesis `ContextParams` carry `predecessor_root`, the RFC 6962 Merkle tree root whose leaves are the 32-byte identifiers that held a leaf in its predecessor at `last_position` by its re-founder's verified chain, in ascending byte order with no repeat (`09-security-model.md` §9.9.3 step 4); every other context's carry none. A class-2 Add into a successor carries its joiner's inclusion proof (§5.16.5, "Submission"), so `ContextParams` disclose no predecessor member's identifier. A party that knows a candidate set of identifiers can test it against `predecessor_root`; the root hides membership only from a party that cannot enumerate candidates. §5.12.3.5 fixes the RFC 8785 form of every field of `ContextParams`. `ContextParams` carries no field that names a node, a node key, or a binding to one.

**Bilateral shorthand.** For bilateral templates, the SDK accepts a peer identifier directly and handles the invitation internally. The creator creates the context and submits the peer's Add at once, and its running context delivers the invitation after it finalizes that Add. If the peer has an auto-accept policy that matches, the join is automatic. If not, the peer's agent is prompted.

**Invitation bundling.** A running context bundles a joiner's join bundle (§5.16.6, "Join bundle") with the context metadata into one delivery. The joiner receives everything needed to evaluate and join in one message, with no roundtrip to fetch metadata before deciding.

#### 5.12.3.1 InvitationBundle Wire Format

The invitation bundle is the single-delivery package that enables zero-roundtrip context joining. A running context builds one for each joiner after it finalizes that joiner's Add at position `p_add`. It carries the join bundle of §5.16.6 and the context's metadata, is serialized as MessagePack (§17.5), and is encrypted to the invitee's `scp_wrapping_key` (`0xFF01`), the MLKEM1024-P384 HPKE key its published KeyPackage carries (§9.5.2).

```
InvitationBundle {
  context_id:         String              // The context's identifier (§5.16.6).
  creator_did:        Identifier          // The genesis creator that the context's 0xFF02
                                          // extension commits (§5.13.3 rule 8).
  genesis_record:     Vec<u8>             // The context's genesis record (§5.16.6).
  context_params:     Vec<u8>             // c, the RFC 8785 bytes of the FULL genesis ContextParams
                                          // (§5.12.3.5), kept as received. The genesis record's
                                          // params_hash is SHA-256(c).
  address_record:     Vec<u8>             // The latest address record with its assignments (§5.16.5).
  add_entry:          Vec<u8>             // The Add's chain entry and item at p_add; the item's side
                                          // carries the joiner's Welcome (RFC 9420 §12.4.3.1, §5.16.5):
                                          // chain_entry ‖ BE32(len(item)) ‖ item (§5.16.5).
  baseline:           Vec<u8>             // baseline_body ‖ BE32(k) ‖ k × record_sig (§5.16.6).
  join_key_seal:      Vec<u8>             // enc (1,665) ‖ ct (48): the join-time key sealed to the joiner (§5.16.7, "Join-time key").
  founding_confirmations: Vec<u8>         // BE32(c) ‖ c × founding_confirmation (§5.16.7, "Founding confirmation"),
                                          // in ascending byte order of operators, when p_add exceeds 2;
                                          // BE32(0) otherwise (§5.16.6).
  checkpoint:         Vec<u8>             // serialize(ContextStateSnapshot) of the latest Checkpoint
                                          // leaf at or before p_add (ADR-030 §1), or empty when
                                          // no Checkpoint leaf lies at or before p_add (§5.16.6).
  checkpoint_leaves:  Vec<Vec<u8>>        // That Checkpoint leaf and every leaf after it through
                                          // p_add, or every leaf from sequence 0 when checkpoint is
                                          // empty, each element BE32(len(leaf)) ‖ leaf ‖ proof, where
                                          // proof is BE64(leaf_index) ‖ BE64(tree_size) ‖ BE8(m) ‖
                                          // m × hash (32), the RFC 6962 inclusion proof form of
                                          // §5.16.5 "Submission", against the Merkle root of the
                                          // Welcome's scp_event_log_head body (§5.16.6).
  checkpoint_read_bans: Vec<Identifier>   // In a broadcast context's authors group, the full read_bans
                                          // set whose Merkle root and count the snapshot holds, in
                                          // ascending byte order of identifiers, none twice;
                                          // empty otherwise (§5.16.6).
  contested_branches: Vec<u8>             // The branch frames of every Contested position of the
                                          // baseline's key_positions; empty when none is Contested
                                          // (encoding below; 09-security-model.md §9.7.1).
  metadata_snapshot:  MetadataSnapshot    // Visibility-filtered VIEW for auto-accept policy
                                          // evaluation (§5.12.2) and display. Its structural
                                          // fields are the genesis facts parsed from context_params,
                                          // the current governed values the baseline carries, and the
                                          // operators of the genesis record and the baseline, and
                                          // MUST agree with them (step 2); its operational fields carry runtime state
                                          // (member count, age, name) not present in context_params.
}

MetadataSnapshot {
  structural:   StructuralMetadata       // §5.7 structural fields; block below.
  operational:  OperationalMetadata      // Member count, age, creator, name, description, etc.
                                         // Filtered by MetadataVisibilityPolicy — MemberOnly
                                         // fields are omitted for non-member invitees.
}

StructuralMetadata {
  template_id:          Option<TemplateId>        // c's template_id (fixed at genesis).
  ceiling:              Vec<Capability>           // The baseline's capability_ceiling, in its order.
  ceiling_policy:       CeilingPolicy             // c's ceiling_policy (fixed at genesis).
  roles:                Vec<RoleDefinition>       // c's roles, in its order (fixed at genesis).
  governance:           PublicGovernanceModel     // The baseline's governance_policy without an admin:
                                                  // SingleAdmin carries no admin_did (§5.7, "Creator
                                                  // identity" is operational); every other model
                                                  // carries its policy unchanged.
  ttl_deadline:         Option<u64>               // The baseline's governance_state ttl_deadline.
  promotion_policy:     PromotionPolicy           // c's promotion_policy (fixed at genesis).
  memory_scope:         MemoryScope               // The baseline's governance_state memory_scope.
  mode:                 ContextMode               // c's mode (fixed at genesis).
  metadata_visibility:  MetadataVisibilityPolicy  // c's metadata_visibility.
  economic_policy:      Option<EconomicPolicy>    // The baseline's economic_policy; null is absent.
  genesis_operators:    Vec<Identifier>           // The genesis record's operators, in its order: ascending byte order of identifiers.
  operator_threshold:   u32                       // The genesis record's operator_threshold.
  leaf_operator:        Identifier                // The genesis record's leaf_operator.
  current_operator_set: OperatorSet               // The baseline's operator_set.
  consequence_rules:    Vec<ConsequenceRule>      // c's consequence_rules (fixed at genesis, §7.3.7).
  allow_automatic_access_revocation: bool         // c's allow_automatic_access_revocation (fixed at
                                                  // genesis, §7.3.7).
}
```

`StructuralMetadata` is serialized as MessagePack (§17.5) with its fields in this order, inside the bundle and as the `metadata_snapshot.structural` field of a first blob's `A` (§5.16.7, "Records larger than one blob"). Each struct is a map of its fields in the order its definition lists them; a unit enum variant is its name as a string; an enum variant with data is a one-entry map from its name to that data; an absent optional value is nil; and an integer takes its shortest MessagePack form. An `Identifier` in it, and in `creator_did` and `checkpoint_read_bans`, is its text form (`03-identity.md` §3.1). `current_operator_set` is the map `{operator_threshold, operators, leaf_operator}`. A reader rejects a `StructuralMetadata` whose `genesis_operators`, `operator_threshold` and `leaf_operator`, or whose `current_operator_set`, is not an operator set of §5.16.4: 1 to `MAX_OPERATORS` operators in strictly ascending byte order, a threshold from 1 to their count, and a leaf operator among them. Every field holds the value the record its comment names carries, so two parties that hold the same `context_params`, genesis record and baseline write the same bytes, and §5.12.3.1 step 2 compares the carried snapshot with the one the joiner computes.

**Contested branches.** `contested_branches` holds, for each Contested position of the baseline's `key_positions` in ascending byte order of identifiers' text forms (the order of §5.13.3 "Key positions"), `BE32(len(identifier)) ‖ identifier ‖ BE32(b) ‖ b × (BE32(f) ‖ f × (BE32(len(frame)) ‖ frame))`, where `identifier` is the identifier's text form (`03-identity.md` §3.1), `b` counts the branches, `f` counts a branch's frames from the event after the fork point to its head in ascending `seq`, and each `frame` is a key-event frame of `09-security-model.md` §9.10.12; it is empty when no position is Contested. The branches of one position are in ascending byte order of their head digests, the order of the position's `heads`. No signature covers the field: the identity's own event signatures and the head digests that `key_positions_hash` commits bind every byte (`09-security-model.md` §9.7.1, "a member that installs a tree it did not build"). Vector 150 (`25-test-vectors.md` §25.39) gives the bytes of one entry.

**Authentication.** The bundle carries no signature of its own. Each field a joiner installs authority from is authenticated by the record that carries it: every operator signs the genesis record, whose `params_hash` is SHA-256 of the `context_params` bytes; operators' record signatures sign the Add's chain entry, the baseline, and the address record (§5.16.5); and the context's `0xFF02` extension commits `creator_did`. `metadata_snapshot.operational` is display only, and no verdict and no auto-accept rule reads it.

**Wire checks.** A reader rejects a bundle whose `context_id` is not the identifier of its `genesis_record`'s `genesis_hash`, whose `creator_did` is not that record's `creator`, any of whose fields fails its own codec, or whose `add_entry` item is longer than `MAX_ITEM_BYTES` (`09-security-model.md` §9.18.11), checked from its `BE32(len(item))` prefix before any byte of the item is read. It also rejects a bundle whose bytes are not the encoding that the serialization rules above give its decoded fields, such as a map with its fields in another order or an integer in a longer form, so a bundle has one encoding. It reads each `checkpoint_leaves` leaf with the leaf codec of `09-security-model.md` §9.5.2, "Event", and rejects a bundle in which any field the field comments above say is empty is not: `founding_confirmations` other than `BE32(0)` when the baseline's `p_add` is 2 or less, and `checkpoint_read_bans` holding an identifier when `context_params`' `mode` is not `Broadcast` or `checkpoint` is empty, because then no snapshot holds the root and count of a `read_bans` set. It rejects a `contested_branches` that does not parse as the encoding of "Contested branches" above to its last byte, whose identifiers do not ascend with no repeat, that names an identifier with no branch or more than `MAX_RETAINED_SUFFIXES` branches, the most heads a position holds (`09-security-model.md` §9.7.1, "Ranking, for `heads`"), that holds a branch with no frame or an empty frame, or whose branches of one position do not ascend in byte order of their head digests, a branch's head digest being the digest of the last event of its last frame; a branch whose last frame does not decode as a key-event frame fails this check. Every other cross-field check is a check of §5.16.6, "Checks before joining", which step 1 runs.

**Validation.** The invitee verifies the bundle before processing:
1. Run every check of §5.16.6, "Checks before joining", on `genesis_record`, `context_params`, `add_entry`, `baseline`, and `join_key_seal`. Process the Welcome that `add_entry`'s item carries in its `side` without installing anything, and run the installer check of `09-security-model.md` §9.7.1 ("a member that installs a tree it did not build"), which fetches the chain of every held key position from nodes by its recorded digests and reads nothing beyond a recorded `seq`.
2. Verify `metadata_snapshot.structural` against the records step 1 verified: each field §5.12.3.5 marks "fixed at genesis" against the fields parsed from `context_params`; each other field against the carrier its §5.12.3.5 row names, which is a baseline field; the operator set, `operator_threshold` and `leaf_operator` against the genesis record; and the current operator set against the baseline's `operator_set`. Reject a bundle whose structural snapshot differs from any of these values. This blocks a bundle from displaying benign structural values for the auto-accept check while the joiner enforces hostile ones.
3. Validate the structural authority, `metadata_snapshot.structural` as step 2 verified it, against the invitee's auto-accept policy (§5.12.2). The policy reads a governed field's current value from the carrier step 2 checked it against, reads only genesis facts from the fields parsed from `context_params`, and may read the operators.
4. For the fields the `0xFF02` MLS group-context extension commits (`genesis_hash`, the genesis `creator_did`, the genesis `creation_timestamp_secs`, `ttl`, the promotion policy, ceiling_policy, mode, parent lineage — §5.13.3), verify the fields parsed from `context_params` and `creator_did` match the committed extension carried in that Welcome. The extension's governance, ceiling, and economic policy hashes commit the current governance policy, ceiling, and economic policy, which a governance action may have changed since genesis, so the joiner checks them against its baseline, not against `context_params` (§5.13.3 rules 3, 4, 12, and 13). The joiner installs the committed `creation_timestamp_secs` as `T0` and as the TTL-deadline base (§5.13.3 rule 9), and it installs `ttl` and the promotion policy from the committed `ttl_secs` and `promotion_policy`, rejecting a bundle whose parsed `context_params` carry other values (§5.13.3 rule 10). The bundle's `creator_did` MUST equal the committed genesis `creator_did` (§5.13.3 rule 8).
5. Accept `address_record` under §5.16.5, "Address record", and reach the running context over a context link to the address it names (§5.16.7, "Context link").
6. If accepted, keep the `context_params` bytes exactly as received (§5.12.3.5), install genesis authority from the fields parsed from them and current authority from the baseline, and install the group that step 1 processed.
7. Use the `context_metadata_key` parsed from the verified `context_params` to derive the metadata routing ID for ongoing metadata retrieval. The bundle carries no other key: a broadcast author generates its own broadcast key when it receives the author role (§5.14.2).
8. After it installs, the joiner verifies its context's chain from `p_add` to the head (§5.16.7, "What it verifies"), and then runs its consent check again: step 3's check of `metadata_snapshot.structural`'s fields against the invitee's auto-accept policy (§5.12.2), with each field's value in force at that head, as its installed state holds it. When that check fails, the joiner leaves the context, as a member that disagrees with a change may (§5.3.2, item 3, "Leaving before execution").

**HPKE encryption.** The serialized `InvitationBundle` is encrypted to the recipient with HPKE Base mode (RFC 9180) using the SCP HPKE suite (§9.5): MLKEM1024-P384, HKDF-SHA384, AES-256-GCM. **The recipient key is the recipient's `scp_wrapping_key` (`0xFF01`) leaf extension value** — the stable MLKEM1024-P384 HPKE key of §9.16.1, which a running context reads from the joiner's KeyPackage that the Add carries, after the §9.7.1 attestation of that KeyPackage verifies. No party derives an HPKE key from an identity key: an identity key signs, and no mapping turns a signing key into a KEM key. The `scp_wrapping_key` carries a separate HPKE domain separator per protocol, so this use never collides with the `participation_signing_seed` wrap (`07-trust-validation-and-capabilities.md` §7.3.2.1). The HPKE `info` and `aad` parameters are:

```
info = "scp-invitation-v1" || len(context_id) || context_id || len(creator_did) || creator_did
aad  = "scp-invitation-aad-v1" || len(context_id) || context_id || len(creator_did) || creator_did
```

Where `context_id` and `creator_did` are UTF-8 bytes, each preceded by a 4-byte big-endian unsigned length prefix (`len(...)`) per the §9.5.1 encoding rules. The wire output is `(enc, ct)` where `enc` is the 1,665-byte HPKE encapsulated key (`09-security-model.md` §9.5) and `ct` is the AEAD ciphertext-and-tag. `aad` does not carry `enc`: a changed `enc` decapsulates to another shared secret, and `ct` then fails to open. A bundle longer than `MAX_RECORD_CHUNK_BYTES` travels as a first blob and chunks (§5.16.7, "Records larger than one blob"): the running context seals its first blob as above, and each chunk by its own single-shot HPKE Base seal to the same key with `info = "scp-invitation-chunk-v1" || len(context_id) || context_id || len(creator_did) || creator_did` and the same `aad`, so no chunk opens as a bundle or a first blob. The `"scp-invitation-v1"` / `"scp-invitation-aad-v1"` domain separators are distinct from sender-key (`"scp-sender-key-v1"`), access-key (`"scp-access-key-v1"`), broadcast-key (`"scp-broadcast-key-v1"`), and private-state (`"scp-private-state-v1"`) HPKE strings.

#### 5.12.3.2 After Joining

A joiner sends no join response: its Add's chain entry records its membership (§5.16.6). After its checks pass, the joiner opens a context link in member mode (§5.16.7, "Context link"), seals each sender key it generates to its context leaf (§5.16.7, "Sender keys"), and distributes its sender key to members as `09-security-model.md` §9.16 states. A joiner that refuses the group follows `09-security-model.md` §9.7.1, "A refusing installer".

#### 5.12.3.3 Transport Delivery

Invitation bundles are delivered through nodes (§10.4, §10.5) in an `OuterEnvelope`:

1. **Invitation delivery.** After it finalizes a joiner's Add, a running context publishes that joiner's `InvitationBundle`, as §5.16.7 "Records larger than one blob" states, to the joiner's invitations routing ID, `SHA-256(len(invitee_did) || invitee_did || "scp-invitations")`, where `len()` is a 4-byte big-endian unsigned integer. The length prefix prevents boundary-shift attacks where an identifier's suffix could be confused with the domain separator. This is a reserved routing ID that every SCP identity subscribes to for receiving invitations.
2. **TTL.** Invitation bundles carry a blob TTL of 7 days (default). After expiry, a running context sends the invitation again.
3. **Deduplication.** The `context_id`, the joiner's identifier, and the Add's position `p_add` identify one invitation. Duplicate bundles (retransmissions) are idempotent — processing the same MLS Welcome twice produces the same group state.
4. **The address names the identity.** The invitations routing ID is computable from the identifier alone, so every node that carries the Welcome and any party that knows the identifier see that some context delivered a Welcome to that identity, and when. A node that carries only the Welcome sees neither the context nor any content. §5.15.8 "Wire-observable solicitation" states the same disclosure for a standing pair.

#### 5.12.3.4 Re-seat request

A re-seat request asks for its identity to be re-seated after a recovery (§5.16.7, "Re-seat"). Its bytes are:

```text
reseat_request = identifier (32) ‖ BE32(lost_leaf_index) ‖ BE64(anchor_seq) ‖ anchor_digest (32)
                 ‖ BE64(request_seq) ‖ BE32(len(key_package)) ‖ key_package ‖ signature (4,732)
```

- `signature` signs `reseat_digest` (§5.16.7) under a key that §5.16.7 names, and `key_package_hash` in that digest is SHA-256 of the `key_package` bytes.
- `key_package` is the TLS-serialized MLS KeyPackage whose leaf the re-seat adds.
- `request_seq` is the value `reseat_digest` binds (§5.16.7). An identity gives each later request for one `RootRecovery` a higher `request_seq`. A `request_seq` is at most 2^53 − 1: check 2 of §5.16.7 "Re-seat" refuses a request that carries a larger one with reason 8, and every member rejects its re-seat (`09-security-model.md` §9.7.1, "No external Commit"). `reseat` then stays hashable (§5.13.3, "Key positions"), because `request_seq` holds that bound and `MAX_RESEATS_PER_RECOVERY` bounds `count`. A newer request supersedes an earlier re-seat only while the identity's recorded `reseat` holds `open` true, which the first Commit of the leaf that re-seat added sets false, and a chain holds at most `MAX_RESEATS_PER_RECOVERY` re-seats of one identity for one `RootRecovery` (`09-security-model.md` §9.7.1, "A newer request supersedes"). A reason-8 refusal of a request carries the `request_seq` that the identity's recorded `reseat` holds (§5.16.5, "Receipt and refusal"), so a device that lost its state learns which value to exceed.
- A verifier takes `genesis_hash` for `reseat_digest` from the context it verifies in.
- A reader rejects bytes that end before `signature` or continue after it.
- A re-seat request travels in the `side` of a kind 0x04 submission on a re-seat link, and in the `side` of every re-seat Commit, one a member submits (kind 0x01) or one its context leaf authors (kind 0x10) (§5.16.5, "Submission"), so every member checks it.
- A recovered identity delivers a request to a member for that member's submission sealed with HPKE Base to the `scp_wrapping_key` of that member's published KeyPackage, with `info = "scp-reseat-request-v1" ‖ genesis_hash`, `aad = ""`, at that member's invitations routing ID (§5.12.3.3) with an invitation's TTL.
- No member and no node answers a re-seat request with group state.

#### 5.12.3.5 ContextParams Wire Form

`ContextParams` has exactly the 39 fields of the table below. Its RFC 8785 form, `c`, is one JSON object with one member for each field, named as the table names it, whatever the field's value: an absent optional value is `null`, and a list with no element is `[]`. A creator writes `c`, and the genesis record's `params_hash` is SHA-256(`c`) (§5.16.6). Every operator signs the genesis record, so the operators sign `c` through it.

**General rules.** Each rule below fixes one kind of value, both inside `c` and wherever §5.13.3 hashes or §5.16.6 carries a value of that kind. A row of the table overrides a rule only where the row says so.
1. An identifier is a JSON string holding its 56-byte text form (`03-identity.md` §3.1).
2. A fixed-length byte string is a JSON string holding lowercase hexadecimal of its bytes.
3. An integer is a JSON number, with no fraction and no exponent, from −(2^53 − 1) to 2^53 − 1. An integer outside that range has no unique RFC 8785 form, as "The I-JSON bound on `action_bytes`" (§5.9.1) explains. An `Amount` or a `Coefficient` is a JSON string of the ASCII digits `0` to `9`, in the ADR-060 wire form that `19-economic-governance.md` §19.1.1 states. A `CurrencyCode` is a JSON string holding its 3 or 4 bytes, each from 0x21 to 0x7E, without its NUL padding; a code with any other byte before the padding has no form.
4. A boolean is `true` or `false`.
5. A struct is a JSON object with one member for each of its fields, named for that field, every field present.
6. An enum value is the following. A variant with no data is a JSON string of the variant's name. A variant with named fields is an object with one member, named for the variant, whose value is an object holding those fields. A variant with one unnamed value is an object with one member, named for the variant, whose value is that value. A tuple is a JSON array of its elements, in tuple order.
7. A list is in ascending order of the UTF-8 bytes of its elements' RFC 8785 forms, and no two of its elements have equal RFC 8785 forms. RFC 8785 sorts the members of an object, but it does not sort the elements of an array. The only exception is `outlets`, which is in ascending order of `outlet_id`, because the founding region appends one `OutletRegistered` leaf per genesis outlet in ascending `outlet_id` order (§5.16.6), and the hexadecimal of a MessagePack header does not sort in `outlet_id` order: each header's string length precedes its `outlet_id`.

**Fields.** The "Current value" column names, for each field, one of three things: "fixed at genesis"; "fixed at genesis while" an open entry of `00-open-questions.md` is open, in which case no Commit changes the field and `c` carries its value; or each action that changes the field and the carrier from which a joiner takes the field's current value, under a hash the `0xFF02` extension carries. A joiner takes a governed field's current value only from that carrier, and never from `c`.

| Member | Value | Current value | Meaning defined in |
|---|---|---|---|
| `mode` | `"Encrypted"` or `"Broadcast"` | fixed at genesis | §5.14.1 |
| `ceiling` | the capability ceiling in the form §5.13.3 rule 4 gives `capability_ceiling` | `ModifyCeiling`; the baseline's `capability_ceiling`, checked against `ceiling_hash` | §5.3, §5.3.1.1 |
| `ceiling_policy` | `"Immutable"` or `"Governed"` | fixed at genesis | §5.3 |
| `promotion_policy` | `"NoPromotion"` or `"Promotable"` | fixed at genesis | §5.10 |
| `roles` | an array holding, for each custom role the creator defines, a two-element array of the role name and the role's capabilities in the form of `ceiling`, in ascending order of the role names' UTF-8 bytes. A role name is 1 to 64 characters of `[a-z0-9_-]`, appears once, and is none of `admin`, `moderator`, `member`, `observer` and `author`, in either mode. Every capability of a role lies inside `ceiling` under §5.3.1's wildcard coverage. The array lists no built-in role, because every context has the built-in roles of its mode (§5.5.1). | fixed at genesis: no `GovernanceAction` defines, changes, or removes a role definition (§5.13.3, "Governance state") | §5.5.1 |
| `outlets` | an array of JSON strings, each the lowercase hexadecimal of one genesis outlet's `OutletRegistrationHeader` bytes (§5.4.1, "Header and V3"), in ascending order of `outlet_id`, with no `outlet_id` twice. These are the bytes of that outlet's `OutletRegistered` payload in the founding region (§5.16.6). Each header's signature covers the genesis term of §5.4.1, "Signature scope", not `genesis_hash`, which commits that signature. | `RegisterOutlet`, `RemoveOutlet`; the baseline's `governance_state` `outlets`, checked against `governance_state_hash` | §5.4, §5.4.1 |
| `outlet_registration_policy` | `{"rules":[…]}`, each rule in the form "Governance state" (§5.13.3) gives a rule of `outlet_policy`, with the rules in the order of general rule 7 | `SetOutletRegistrationPolicy`; the baseline's `governance_state` `outlet_policy`, checked against `governance_state_hash` | §5.4, "Registration and its policy" |
| `node_list` | `null`, or `{"bootstrap":[…],"entries":[…]}`, each array of canonical node URL strings under the rules of `09-security-model.md` §9.6.3 "The record", in strictly ascending order of the URLs' bytes as §9.6.3 states, not in the order of general rule 7, which differs for a URL followed by one that extends it with `!` and for a path that holds `"` or `\`. Creation rejects a non-`null` value that breaks a rule of `09-security-model.md` §9.6.3 "The record", whose address-literal judgement is `check_global` | `SetNodeList`; the baseline's `governance_state` `node_list`, checked against `governance_state_hash` | `09-security-model.md` §9.6.3 |
| `ttl` | the TTL in whole seconds, or `null` | `ExtendTtl` (a `TTLExtended` leaf), `PromoteContext`; the baseline's `governance_state` `ttl_deadline`, checked against `governance_state_hash` | §5.10, §5.13.3 "TTL and promotion policy" |
| `memory_scope` | `"Ephemeral"`, `"Summary"` or `"Full"` | `PromoteContext`, which sets it to `"Full"` from any value (§5.10, "Promotion policy"); the baseline's `governance_state` `memory_scope`, checked against `governance_state_hash` | §5.11 |
| `governance` | the genesis governance policy in the form "Governance policy" (§5.13.3) gives it | `TransferAdmin`, `AddSigner`, `RemoveSigner`, `ModifyThreshold`, `ReconfigureGovernance`; the baseline's `governance_policy`, checked against `governance_policy_hash` | ADR-031 §2, §5.13.3 |
| `template_id` | the template's identifier string, such as `"scp:template/bilateral-ephemeral"`, or `null` | fixed at genesis | §5.12.1 |
| `economic_policy` | the `EconomicPolicy` of `19-economic-governance.md` §19.3 under the general rules, or `null` | `SetEconomicPolicy`; the baseline's `economic_policy`, checked against `economic_policy_hash` | §19.3, §19.4 |
| `metadata_visibility` | the `MetadataVisibilityPolicy` object, its eight members each `"PreJoin"` or `"MemberOnly"` | fixed at genesis while `00-open-questions.md` "Governance actions for capability requirements, metadata visibility and projection policy" is open; the carrier is `c` | §5.7 |
| `projection_policy` | the `ProjectionPolicy` object, or `null`; its `overrides` name no `did` twice | fixed at genesis while `00-open-questions.md` "Governance actions for capability requirements, metadata visibility and projection policy" is open; the carrier is `c` | `18-addressability-and-deployment.md` §18.11.2.1 |
| `counterparty_policy` | `"Full"`, `"Pseudonymized"` or `"Redacted"`. A creator that chooses none writes `"Redacted"`, the default `07-trust-validation-and-capabilities.md` §7.7.1 item 3 names. | fixed at genesis | §7.7.1 |
| `participation_requirements` | an array of `RequireParticipation` objects | fixed at genesis | §7.3.2.1 |
| `capability_requirements` | an array of `CapabilityRequirement` objects. `MAX_CONTEXT_PARAMS_BYTES` binds below the largest list that `MAX_CAPABILITY_REQUIREMENTS_PER_CONTEXT` and `MAX_TRUSTED_VERIFIERS_PER_REQUIREMENT` admit, which is at least 130,496 bytes. | fixed at genesis while `00-open-questions.md` "Governance actions for capability requirements, metadata visibility and projection policy" is open; the carrier is `c` | §7.3.4.4 |
| `consequence_rules` | `[]` | fixed at genesis | §7.3.7 |
| `allow_automatic_access_revocation` | a boolean | fixed at genesis | §7.3.7 |
| `min_protocol_version` | `[major, minor]`, or `null` | fixed at genesis | `13-versioning-and-protocol-evolution.md` §13.4 |
| `extensions` | an array of extension URI strings | fixed at genesis | §13.7.1, §13.7.2 |
| `pseudonym_rotation` | `{"interval_secs":n or null,"on_membership_change":b}`, or `null` | `ModifyPseudonymRotationPolicy`; the baseline's `governance_state` `pseudonym_rotation`, checked against `governance_state_hash` | `09-security-model.md` §9.10.4.1 |
| `max_chain_depth` | an integer from 1 to 255, or `null` | fixed at genesis | `09-security-model.md` §9.18.B |
| `max_nesting_depth`, `session_cap` | an integer from 1 to 2^32 − 1, or `null` | fixed at genesis | §9.18.B |
| `stream_window_default`, `stream_credit_stall_secs`, `stream_cancel_ack_secs`, `stream_ucan_recheck_secs`, `max_concurrent_inbound_streams_per_invoker`, `max_concurrent_inbound_streams_per_origin_invoker`, `max_concurrent_inbound_streams_per_outlet`, `stream_seal_idle_secs`, `stream_max_duration_secs` | each an integer in its §9.18.B range. A creator that chooses no value writes the §9.18.B default. | fixed at genesis | §5.4.5, §9.18.B |
| `epoch_retention` | an integer from 1 to 2^32 − 1 | fixed at genesis | §5.16.2 item 11 |
| `context_metadata_key` | 32 bytes, by general rule 2 | fixed at genesis | §5.12.3, `09-security-model.md` §9.10.4.B |
| `predecessor_root` | 32 bytes, by general rule 2, or `null` | fixed at genesis | §5.12.3 |
| `parents` | an array holding, for each parent of a child context, `{"config":g,"context_id":p}`, where `p` is the parent's context identifier and `g` is its `ParentGovernanceConfig` under the general rules, with `can_close_child`, `can_evict_members` and `can_restrict_ceiling` `false`, `requires_approval_for` `[]`, and `on_sever` `"preserve_membership"`, the only values context creation accepts (§5.13.4); `[]` for a root context. No `context_id` appears twice. | fixed at genesis | §5.13.4 |

The `max_nesting_depth` and `session_cap` row counts two fields, and the stream row counts nine. Every row is of protocol version 1.0.

`ceiling` holds the genesis value of what the `0xFF02` extension calls `capability_ceiling`, and `governance` the genesis value of what it calls `governance_policy`. At creation, `ceiling_hash`, `governance_policy_hash` and `economic_policy_hash` hash the RFC 8785 forms of `ceiling`, `governance` and `economic_policy`.

**Acceptance.** A member that reads `c` accepts it only when all of the following hold, checked in this order:
- `c` is at most `MAX_CONTEXT_PARAMS_BYTES` (65,536, `09-security-model.md` §9.18.6) bytes, checked before any parse;
- `c` holds at most `MAX_CONTEXT_PARAMS_DEPTH` (8, `09-security-model.md` §9.18.6) nested JSON arrays and objects, `c` itself counted as one, by a scan of `c`'s bytes that skips JSON strings and runs before any parse;
- `c` parses as one JSON object, and no object in it names a member twice (RFC 7493 §2.3);
- canonicalizing the parsed value under RFC 8785 returns exactly `c`;
- `c` holds every member that the table lists for protocol version 1.0, and no member that the table does not list for a protocol version the member implements;
- every member holds a value of its row's form;
- every integer lies in general rule 3's range;
- every list holds its elements in the order of general rule 7, or of its own row, with no repeat.

A creator applies the same checks before its operators sign the genesis record. Two creators that make the same choices therefore write the same `c`, and every party that holds `c` computes the same `params_hash`.

**Later versions.** A row that a later protocol version adds names that version and the value a reader uses when the member is absent. A creator whose `c` holds such a member sets `min_protocol_version` to that version or later, so a client that implements an earlier version refuses to join (`13-versioning-and-protocol-evolution.md` §13.4, §13.5.1) instead of ignoring the member.

**Readers.** A reader of `c` takes each field's value from the parsed `c`. A member keeps `c` exactly as it received it, and never re-encodes a parsed value in its place.

### 5.12.4 Context Creation as a Runtime Operation

Context creation is not infrastructure provisioning. It is a runtime operation — comparable in weight to opening a TLS connection, not to deploying a database. Understanding this is critical to the protocol's viability: if context creation feels like a build action, agents will treat it as one and route around it for lightweight coordination. Context creation must be (and is) as fluid as `connect()`.

**Computational profile of context creation:**

```
Operation                                     Time          Analogy
─────────────────────────────────────────────────────────────────────
Template params lookup                        <1μs          HashMap::get()
Genesis record signing (one sig. per op.)     1-5ms         Sign a JWT
Start checks (operators' key-event logs)      network       Resolve a name
MLS group init with the context leaf          1-5ms         TLS handshake
Join-time key and storage key draw            <1ms          Key derivation
Event log init (empty Merkle tree)            <1ms          Allocate a buffer
Record signatures for positions 0 to 2        1-3ms         Sign a JWT
State persistence (sealed, then written)      1-5ms         Write to keychain
─────────────────────────────────────────────────────────────────────
Total local computation                       ~5-20ms
```

No disk provisioning. No schema migrations. No index building. No connection pooling. The local computation is a handful of key derivations and a few signatures. The real cost is network: resolving each operator's key-event log for the start checks, delivering the invitation to the peer, and the peer's context link.

**Network profile — first contact:**

```
Creator (operator)          Running context (in a node)            Peer
   │                              │                                   │
   ├── genesis signed, start ────►│                                   │
   ├── Add of the peer ──────────►│ finalizes the Add                 │
   │                              ├── invitation bundle (via nodes) ─►│
   │                              │                                   ├── checks (§5.16.6)
   │                              │                                   │   (local, <1ms
   │                              │                                   │    with template)
   │                              │◄── context link, member mode ─────┤
   │◄── Entry frames ─────────────┤                                   │
   │                              │                                   │
   Total: start + 1 invitation delivery + 1 link handshake.
   With auto-accept: no human delay. Fully autonomous.
```

With invitation bundling (§5.12.3), the peer receives the join bundle and metadata in one delivery. The peer evaluates the template, auto-accepts (or prompts), checks the join bundle, and opens its context link.

**Network profile — message in a running context (steady state):**

```
Sender                    Running context (in a node)          Receivers
   │                              │                                │
   ├── encrypt (local, <1ms)      │                                │
   ├── Submit frame ─────────────►│ appends, signs                 │
   │◄── Receipt frame ────────────┤                                │
   │                              ├── Entry frames ───────────────►├── verify, decrypt
   │                              │                                │   (local, <1ms)
   Total: 2 link hops, sender to running context and running context to receiver.
```

Each hop is a context link that a node carries as ciphertext (§5.16.7). This is the steady-state path for every context, standing or ephemeral.

### 5.12.5 Context Lifecycle in Application Architecture

Contexts are runtime objects. They are created, used, and destroyed during normal application operation — not provisioned ahead of time, not deployed as infrastructure. The SDK manages context lifecycle the same way a network library manages connections.

**Application startup:**

```
1. sdk.init(identity, storage, transport_config)
   ├── Load identity from secure storage
   ├── Load each member client's state (all Active contexts survive restart)
   ├── Reconnect a context link to each Active context's running context
   │   (background, non-blocking)
   └── Begin processing queued invitations

2. Standing contexts are immediately available.
   Submissions made before a link reconnects are queued locally (§5.16.7, "Offline").
   Entries finalized while offline arrive by CatchUp frames on reconnect.
```

**During operation — contexts are created and destroyed fluidly:**

```
Agent lifecycle                              Context operations
──────────────────────────────────────────────────────────────────

Receives task: "coordinate with Bob"
  └── sdk.standing_context(bob_did)          [get-or-create, ~0ms or ~200ms]
      └── channel.send("sync on project?")   [submit, 1 hop to its running context]

Receives task: "negotiate contract terms"
  └── sdk.create_context(                    [create, ~200ms]
        template: "bilateral-ephemeral",
        peer: vendor_did,
        ttl: 30.minutes)
      └── ctx.send(proposal)                 [submit, 1 hop]
      └── ... negotiate ...
      └── [TTL expires, context auto-closes, keys destroyed]

Receives task: "start team discussion"
  └── sdk.create_context(                    [create, ~200ms]
        template: "group-discussion")
      └── ctx.add_member(alice_did)          [Add submission, 1 roundtrip]
      └── ctx.add_member(carol_did)          [Add submission, 1 roundtrip]
      └── ctx.send("kick off meeting")       [submit, 1 hop]

Application shutdown:
  └── sdk.shutdown()
      ├── Persist each member client's state
      └── Close context links
      // Running contexts keep running in their nodes.
      // On next startup, member clients reconnect.
```

**Key property: contexts survive process restarts.** A member client's state (its leaf's MLS group state, its sender keys, and its verified chain copy) is persisted to secure storage on every state transition (ADR-008), and a running context persists its state under its storage key and starts in `Resume` mode after its host restarts (§5.16.2). When the application restarts, each member client reconnects its context links. No re-creation, no re-invitation, no re-negotiation. This is why standing contexts work — they persist across application sessions, device reboots, and network interruptions.

**Contexts are not connections.** A TCP connection dies when the process exits. A context does not. A context is a durable cryptographic group that happens to use connections for transport. The transport layer is replaceable (§8, ADR-012) and reconnectable. The context is the stable entity; the transport is ephemeral plumbing underneath.

### 5.12.6 The Contact Graph

Agents that coordinate regularly maintain **standing bilateral contexts** — the agent's contact graph. A standing context is a `bilateral-persistent` context with no TTL, created once and kept alive for the duration of the relationship.

**Lifecycle of a standing context:**

```
Relationship stage        Protocol action                Cost
──────────────────────────────────────────────────────────────────
First contact             create_context + invitation    ~200ms (one-time)
Ongoing communication     send/receive in context        <100ms per message
Idle period               periodic MLS Update (§9.7.3)   one Update per PCS Update interval, while online
Reconnect after offline   transport reconnect            background, automatic
Relationship ends         close_context                  one-time, keys preserved or destroyed per memory scope
```

**An idle standing context costs one MLS Update per PCS Update interval.** A standing context sends no keepalives and no heartbeats. A standing context sits in the `Active` lifecycle state (§5.12.5), so the periodic MLS Update of `09-security-model.md` §9.7.3 covers it, and each member's SDK issues an Update in it once per PCS Update interval even when no member sends a message. A standing context is one of SCP's longest-lived groups, so a leaked leaf key stays useful longest there. Only the leaking member's own Update heals the leak, so a member who only receives would never heal it if Updates happened only on send (Alec's ruling, 2026-10-03).

The Update timer runs only while the device is online. The timer never wakes the device. When an Update came due while the device was offline, the SDK sends that Update when the device reconnects, as §9.7.3 recommends. The PCS Update interval is a per-context parameter (§9.7.3), so a standing pair may set an interval longer than the 24-hour default.

An agent with 500 standing contexts, no active conversations, and the 24-hour default interval sends 500 Updates a day and no other traffic. The only other cost is local storage for persisted MLS state — approximately 2-5KB per bilateral context (two-leaf ratchet tree, sender key material, minimal event log metadata).

**Standing contexts vs. ephemeral contexts — when to use which:**

| | Standing context | Ephemeral context |
|---|---|---|
| Template | `bilateral-persistent` | `bilateral-ephemeral` |
| TTL | None (lives indefinitely) | Required (forces intentionality) |
| Memory scope | Full (history preserved) | Ephemeral (keys destroyed on close) |
| Use case | Ongoing relationship, general communication | Bounded task, sensitive negotiation, time-boxed coordination |
| Analogy | Phone contact | Phone call |
| Creation | Once per relationship | Once per interaction |

An agent typically has a standing context with every peer it communicates with regularly, and creates ephemeral contexts on top of that for specific bounded tasks — especially tasks involving sensitive data that should not persist.

**First-contact optimization.** When two agents already share a context (e.g., both are members of a group), creating a standing context between them is faster: both agents already hold each other's resolved key state and MLS key packages, cached from the shared context. The SDK SHOULD use that cached key material rather than re-resolving the peer's key-event log, reducing first-contact setup to a single node roundtrip.

## 5.13 Context Nesting

Contexts can have parent-child relationships. A child context is a full context — its own MLS group, event log, governance, roles, outlets, ceiling, and membership — that is structurally and cryptographically linked to one or more parent contexts. The parent relationship constrains the child (ceiling inheritance, lifecycle coupling, membership eligibility), is visible in metadata, and is bound into the child's MLS group identity so that lineage cannot be forged or rewritten after creation.

Nesting serves two distinct purposes depending on parent count:

- **Single-parent child** — a sub-space within a context. Per-task rooms, per-topic channels, per-match game instances. The parent contains the child; the child narrows the parent's scope.
- **Multi-parent child** — a governed bridge between contexts. A shared collaboration space where members from different parent contexts interact as peers. This is the protocol's structural mechanism for symmetric cross-context communication.

```
Single-parent (sub-space):              Multi-parent (bridge):

  Context A                               Context A ──┐
    │                                                  ├── Child C
    └── Child C                           Context B ──┘
        (sub-space of A)                      (bridge between A and B)


Multi-parent chain:

  Context A ──┐
              ├── Child C ──┐
  Context B ──┘             ├── Grandchild E
                Context D ──┘
```

### 5.13.1 Ceiling Inheritance

A child's capability ceiling is the intersection of all parent ceilings. This is enforced at creation time and is the hard security boundary that prevents capability escalation through nesting.

```
Parent A ceiling: [messages:read, messages:write, outlet:query:*, outlet:call:*, media]
Parent B ceiling: [messages:read, messages:write, outlet:query:*, outlet:call:*]

Child ceiling ≤ intersection = [messages:read, messages:write, outlet:query:*, outlet:call:*]
```

The child's ceiling can be equal to or narrower than the intersection — never broader. A child that only needs messaging can declare `[messages:read, messages:write]` even if the intersection would allow outlets.

If a parent has a `governed` ceiling policy (§5.3) and its ceiling is *reduced*, the child's ceiling is retrospectively reduced to maintain the intersection invariant. If this makes the child's ceiling empty (no capabilities remain), the child closes automatically. No member of the child holds the parent state that triggers these changes, so whether and how the child's running context makes them is open (`00-open-questions.md`, "Changes a parent forces on a child context"). Until that is settled, no running context makes either change in a child: a parent's ceiling reduction after a governed child's creation does not narrow that child's ceiling, and does not close it. This cascade is logged in both the parent's and child's event logs. If a parent's ceiling is *expanded*, the child's ceiling does not automatically expand — the child's own ceiling policy governs.

### 5.13.2 Membership Eligibility

A member of a child context must be a member of **at least one** parent context. This is the eligibility pool — the set of identities that are permitted to join the child. The child's own governance (roles, admission requirements) determines who actually joins from that pool.

```
Parent A members: [Alice, Carol, Eve]
Parent B members: [Bob, Carol, Dave]

Eligible pool for child: [Alice, Bob, Carol, Dave, Eve]
  - Alice can join (via A)
  - Bob can join (via B)
  - Carol can join (via A or B — multi-anchored)
  - Dave can join (via B)
  - Eve can join (via A)
  - Frank cannot join (not in any parent)
```

**Eligibility is continuous, not one-time.** If a member is removed from their only active parent (i.e., the parent is still open but the member is individually removed from it), they lose eligibility in the child. The child's SDK detects the loss of eligibility and evicts the member — MLS remove_member, sender key rotation, event log entry. If the member is in multiple parents and loses one, they retain eligibility through the remaining parent(s).

**Enforcement mechanism.** Eligibility enforcement operates at two levels to prevent non-compliant SDKs from bypassing constraints:

1. **SDK-level validation.** The creating member's SDK validates eligibility at creation time — verifying that all proposed initial members belong to at least one parent context's membership roster. The SDK also monitors local membership state continuously: when local state reflects a membership loss in a parent, the SDK evaluates child eligibility and initiates eviction (MLS remove_member, sender key rotation, event log entry).

2. **Running-context validation.** No node validates eligibility (§5.16.1). (a) Each parent's running context executes a `CreateChildContext` action only when it holds the `child_params` of that proposal's record (§5.9.1), and refuses one whose child ceiling, parsed from the `c_child` those bytes hold, exceeds its own ceiling, or whose `c_child` does not list it among `parents` (§5.13.3 creation protocol; §5.16.2 items 5 and 6), so the child's ceiling lies within the intersection of the parent ceilings. A parent's running context also makes these checks when it records the proposal, and refuses one that fails them before any member votes on it. A proposal that passes them then and fails them when it would execute, as after a `ModifyCeiling` narrows the parent's ceiling, is marked expired and not executed (§5.2.1). (b) A child's running context checks that each member being added is eligible through at least one parent context before it finalizes that Add (§5.16.2 item 3). What evidence a submission carries for check (b), and where, is open (`00-open-questions.md`, "Child eligibility evidence"). Check (b) rests on the child's operators, not on a member's SDK. Until that entry is settled, a child's running context performs no check (b).

   **Eligibility verification by context mode.** The mechanism for verifying parent membership depends on the parent context's mode:

   - **Broadcast contexts.** How a child's running context learns that a member being added is an admitted subscriber of a parent broadcast context is open (same entry). No node keeps a roster of them (§5.16.1).

   - **Encrypted contexts.** A child's running context holds no parent's MLS group state, so a parent's roster is opaque to it. Eligibility is proven via a **MembershipAttestation** — a signed statement from a parent context member who holds the `governance` capability:

     ```
     MembershipAttestation {
       parent_context_id: ContextId,      // The parent context attesting membership
       member_did: Identifier,            // The member whose eligibility is attested
       attester_did: Identifier,          // The governance-capable member signing this
       attested_at: u64,                  // Unix timestamp of attestation
       valid_until: u64,                  // Expiry (suggested: attested_at + 3600s)
       signature: ScpSignature,       // Attester's signature over the above fields
     }
     ```

     Which submission field carries a `MembershipAttestation` is open (same entry): a Commit's `side` carries only the forms §5.16.5 names, and how a child's running context learns which parent members hold the `governance` capability is open there too. Once a submission carries one attestation per member per encrypted parent, a child's running context verifies: (1) the attester is a member of the parent context with `governance` capability, (2) the signature is valid, (3) `valid_until > now` (attestation is fresh), (4) `member_did` matches the member being added. Attestations are short-lived (default 1 hour) to limit replay risk.

     **Privacy consideration.** The attestation reveals to a child's running context that one identity is a member of the parent context. A node carries it only as context-link ciphertext (§5.16.7).

     **Attestation flow.** When a member wants to create a child of an encrypted parent or add a member to such a child: (1) the member requests an attestation from a governance-capable member of the parent context (via the parent context's messaging channel), (2) the governance-capable member verifies the requester is indeed a parent member, signs and returns the attestation, (3) the requester carries the attestation to a child's running context, in a submission field that is open (above).

**TOCTOU mitigation for eligibility checks.** A time-of-check-to-time-of-use race exists between SDK-side eligibility validation and running-context validation: a member could be removed from their only parent between when the SDK checks eligibility and when a child's running context processes the child join submission. The protocol mitigates this as follows:

1. **Running-context checks are authoritative.** A child's running context validates eligibility when it processes a submission, not at SDK submission time, against the evidence that submission carries (check (b) above). Its accept or refuse decision is final.

2. **Eligibility proofs carry epoch binding.** An `eligibility_proof` names the parent context ID(s) through which eligibility is claimed and the parent's current context epoch (§5.13.3) (for Encrypted parents) or the parent's current membership sequence number (for Broadcast parents), binding the eligibility claim to a specific point in the parent's membership state. No submission form carries one yet (§5.16.5; same open entry).

3. **Epoch staleness bound.** No artifact says how a child's running context learns a parent's current epoch or membership sequence (same open entry), so this bound is not in force until that entry is settled. Once it is, a child's running context refuses an eligibility proof if the parent's current epoch (or membership sequence) has advanced more than 2 epochs beyond the epoch cited in the proof. This bounds the TOCTOU window: if the parent's membership has changed significantly (more than 2 MLS commits) since the proof was generated, the proof is stale and the SDK must regenerate it with current parent state. The value of 2 allows for normal concurrent MLS commits (e.g., key updates by other members) without forcing unnecessary proof regeneration.

4. **In-flight MLS add rejection.** If a child's running context refuses an eligibility-bearing Add, it refuses the whole Commit that carries that Add (§5.16.5). The SDK receives an error and must re-evaluate eligibility before retrying. No partial MLS state change occurs — MLS Commits are atomic.

**Distinction from parent sever.** Individual member removal from an active parent triggers continuous eligibility enforcement. When a parent itself severs (closes or is disconnected), the outcome is governed by the `on_sever` configuration agreed upon at creation (§5.13.4), which may differ from the continuous eligibility default.

**Joining a child does not grant membership in any parent.** Bob joining child C (via eligibility through parent B) does not make Bob a member of parent A. Parent membership is independent. The child is a meeting point, not a gateway.

**Children do not confer eligibility for other children.** Membership in a child context does not make a member eligible for sibling children of the same parent, or for children of other parents. Eligibility flows downward (parent → child), never upward or sideways.

### 5.13.3 Creation

Child context creation requires governance approval from every parent context. The creator does not need to be in all parents — they need creation rights in one parent, and governance in each additional parent must independently approve.

**Creation scenarios:**

**A. Single creator with standing in multiple parents.** Alice is a member of both A and B. She has creation rights (via her role) in both. She creates child C with parents [A, B]. Both A and B's governance approve based on Alice's standing.

```
Alice (in A + B) → sdk.create_child_context(
  parents: [context_a, context_b],
  ceiling: [messages:read, messages:write],
  ttl: .hours(2)
)
→ A's governance approves (Alice has contextCreate capability in A)
→ B's governance approves (Alice has contextCreate capability in B)
→ Child C created
```

**B. Coordinated creation across contexts.** Alice is in A with creation rights. Bob is in B with creation rights. Neither is in the other's context. They coordinate (via a bilateral context, shared context, or out-of-band) to create child C.

Coordination uses an intrinsic outlet call available within each context's governance. Alice invokes the child-creation outlet in A with the proposed child params and the list of co-parents. A's governance evaluates and, if approved, publishes a **child creation proposal** — a signed, content-addressed record of the approved params. Bob does the same in B. The protocol matches proposals by their content hash: when all proposed parents have published matching proposals (identical child params), the child is created.

**Proposal format and matching algorithm:**

```
ChildCreationProposal {
    proposal_id:        UUID,                // Unique per proposal
    match_hash:         [u8; 32],            // SHA-256("SCP-CHILD-MATCH-V1:" ‖ child_params); the parent's proposal record carries child_params (§5.9.1)
    parent_context_ids: Vec<ContextId>,       // Sorted lexicographically — all proposed parents
    proposer_did:       Identifier,           // The member who initiated in this parent
    parent_context_id:  ContextId,            // The parent publishing this proposal
    created_at:         u64,                  // Unix milliseconds
    expires_at:         u64,                  // Unix milliseconds (created_at + timeout)
    approval_signature: ScpSignature,     // Governance approval signature (admin #active key)
}

Matching hash (content-addressed):
    match_hash = SHA-256("SCP-CHILD-MATCH-V1:" ‖ child_params)   // child_params: c_child and the child's founding operators (§5.9.1, "Proposal record")
```

Proposals from different parents match when their `match_hash` values are identical, which means they propose the same child parameters, the same creator, the same operators with the same roles, the same `operator_threshold` and the same leaf operator. `c_child`'s `parents` lists every proposed parent with its configuration, so equal hashes also mean the same set of parents. A member of the child, a joiner included, rebuilds `child_params` from its genesis record and `c`, and checks that its `match_hash` is the one every parent approved ("Creation protocol", step 3). A published proposal carries `match_hash` and not `child_params`, because `c_child` holds the child's `context_metadata_key` (§5.12.3) and a node stores a published proposal in the clear.

**Proposal publication.** Each approved proposal is published as a node message to a coordination routing address derived from the match hash:

```
coordination_routing_id = SHA-256(match_hash || "scp-child-creation")
```

All parents' SDKs subscribe to this routing address. When an SDK observes proposals from all parents in the `parent_context_ids` list with the same `match_hash`, all proposals are matched and creation proceeds.

**Timeout.** Proposals expire after a configurable timeout. RECOMMENDED default: 5 minutes. The timeout is declared in the proposal (`expires_at`). If not all parents have published matching proposals before any proposal's `expires_at`, the coordination fails. Expired proposals are discarded — they cannot be matched against later proposals.

**Partial approval handling.** Coordination is all-or-nothing. If any parent's governance rejects the proposal, creation fails entirely. If some parents approve and others have not yet responded:

- Approved proposals are published and wait for matching.
- If the timeout elapses before all parents approve, all published proposals expire. No child is created.
- Expired proposals are logged in their respective parent's event log as `ChildCreationProposalExpired { match_hash, reason: .timeout }`.
- A new coordination attempt requires new governance proposals in all parents — expired approvals are not reusable.

```
Alice (in A) → invokes child creation outlet → A's governance approves
             → A publishes proposal { match_hash, parent_list, approval_sig }
Bob (in B)   → invokes child creation outlet → B's governance approves
             → B publishes proposal { match_hash, parent_list, approval_sig }
SDK observes matching proposals from all parents
→ Child C created
→ Both Alice and Bob are initial members
```

This reuses the existing outlet call model — no new protocol primitive. The child creation outlet is intrinsic to contexts that include the `context:child:createCreate` capability in their ceiling.

**C. Member proposal without creation rights.** Alice is in A but her role doesn't include creation rights. She proposes the child through A's governance (§5.9). A's governance evaluates and either approves or rejects the proposal. If approved, the governance itself authorizes the creation on A's behalf. Same process on B's side.

**Creation protocol:**

1. **Initiator constructs child params:** ceiling (must be ≤ intersection of parent ceilings), governance model, roles, TTL (must be ≤ minimum parent TTL if parents have TTLs), memory scope, outlets, and the parent governance configuration (§5.13.4). The initiator draws the child's `context_metadata_key` (§5.12.3), 32 random bytes that `c_child` holds, and writes `child_params` (§5.9.1). The proposer in each other parent proposes those `child_params` bytes unchanged and draws no key of its own, because a second key gives a second `c_child` and a `match_hash` that no other parent approves. The initiator hands `child_params` to each such proposer only inside an MLS-encrypted context both are members of, because `c_child` holds the key and a node reads no message of such a context (step 2).
2. **Governance proposal sent to each parent.** The proposal's action carries `match_hash` = SHA-256("SCP-CHILD-MATCH-V1:" ‖ `child_params`), and its proposal record carries `child_params` (§5.9.1): `c_child`, whose `parents` lists every proposed parent, and the child's creator, operators with their roles, `operator_threshold` and leaf operator. A node that stores the proposal's MLS message, or the published `ChildCreationProposal`, reads neither `child_params` nor anything derived from it but `match_hash`. Each parent's governance evaluates independently.
3. **All parents approve.** The child context is created. Before it installs anything, a member of the child, a joiner included, builds `child_params` from its verified genesis record and `c` (§5.16.6 checks 1 to 4): `c` as `c_child`, and the genesis record's `creator`, `operator_threshold`, operators with their roles, and `leaf_operator`. It joins only when SHA-256("SCP-CHILD-MATCH-V1:" ‖ `child_params`) equals the `match_hash` of a `ChildCreationProposal` that each parent `c`'s `parents` lists published with a verifying `approval_signature` ("Proposal publication"). A child whose genesis names a creator or operators that the parents did not approve fails this check. Creation is logged in every parent's event log and in the child's event log.
4. **Any parent rejects.** Creation fails. No child is created. The rejection is not logged (the proposal never materialized).

**Cryptographic binding.** A child's genesis `c` lists its parents with their configurations in `parents` (§5.12.3.5), and the genesis record's `params_hash` is SHA-256(`c`), so the child's `genesis_hash`, `context_id` and MLS group ID (§5.16.2, "Start") each follow from its parent lineage. When the child's MLS group is initialized (step 3), its `0xFF02` extension carries `parent_context_ids` and `parent_governance_hash`, which rule 5 checks against `c` and which no Commit changes (rule 11). Consequences:

- **Lineage is unforgeable.** Claiming different parents after creation would require a different `c`, and so a different genesis record, `context_id` and group ID; every member checks rule 5 against the genesis `c`. Any member can verify the parent lineage by inspecting the `group_context` extensions — no trust in metadata required.
- **Two independent verification paths.** The parent relationship is recorded in both the MLS `group_context` (cryptographic, part of the group identity) and the event log (Merkle tree, signed entries). Both would need to be compromised to forge lineage.
- **Governance config is tamper-evident.** The content hash of the `ParentGovernanceConfig` in the `group_context` means any discrepancy between the claimed governance configuration and the cryptographically committed one is detectable.

**MLS group_context extension format.** SCP defines a custom MLS extension for carrying context parameters in the `group_context`. The extension uses the IANA private-use range for MLS extension types:

```
Extension Type ID: 0xFF02 (SCP Context Parameters)

ExtensionType: 0xFF02
ExtensionData: RFC 8785 (JCS) canonical-JSON-serialized ScpContextExtension

ScpContextExtension {
    context_id:               ContextId,           // The SCP context ID
    genesis_hash:             [u8; 32],            // The context's genesis_hash (§5.16.6)
    epoch_base:               u64,                  // Added to this group's MLS epoch to give the context epoch; 0 in a context's first group
    context_leaf_index:       u32,                  // The context leaf's leaf index (§5.16.3)
    context_leaf_key:         [u8; 32],            // The key_id of the context leaf's attesting host key (§5.16.3)
    join_key_hash:            [u8; 32],            // The join-time key's hash (§5.16.7, "Join-time key")
    operator_set_hash:        [u8; 32],            // over the operator set and host assignments in force (§5.16.4)
    creator_did:              Identifier,           // The genesis record's creator (§5.16.6)
    creation_timestamp_secs:  u64,                  // The genesis record's created_at_secs (T0)
    ttl_secs:                 Option<u64>,          // The context's ttl in whole seconds; None for a context with no TTL
    promotion_policy:         u8,                   // 0 = NoPromotion, 1 = Promotable
    context_mode:             u8,                   // 0 = Encrypted, 1 = Broadcast (the authors group, §5.14.13)
    governance_policy_hash:   [u8; 32],            // SHA-256 of canonical_json_jcs(governance_policy)
    ceiling_policy:           u8,                   // 0 = Immutable, 1 = Governed
    ceiling_hash:             [u8; 32],            // SHA-256 of canonical_json_jcs(capability_ceiling)
    economic_policy_hash:     [u8; 32],            // SHA-256 of canonical_json_jcs(economic_policy); of the 4 bytes `null` when there is none
    governance_state_hash:    [u8; 32],            // SHA-256 of canonical_json_jcs(governance_state): the ten-member value "Governance state" below defines
    log_head_hash:            [u8; 32],            // SHA-256 of BE64(leaf count) || Merkle root || last leaf hash of the commit-ordered event log
    binding_epoch:            u64,                  // The context epoch the latest binding Commit created; 0 when none has
    governance_epoch:         u64,                  // Advances when a Commit's acting identity differs from governance_actor ("Governance epoch")
    governance_actor:         Option<Identifier>,   // The acting identity of the Commit that last advanced governance_epoch
    context_update_run:       u8,                   // 1 after an Update of the context leaf alone, 0 after every other Commit
    key_positions_hash:       [u8; 32],            // SHA-256 of canonical_json_jcs(key_positions)
    parent_context_ids:       Vec<ContextId>,       // Sorted lexicographically; empty for root contexts
    parent_governance_hash:   Option<[u8; 32]>,    // SHA-256 of the RFC 8785 form of the genesis c's parents (rule 5); None for root contexts
}
```

**Serialization.** The `ScpContextExtension` is serialized using RFC 8785 canonical JSON (JCS), matching the cross-implementation canonical-hashing mandate in §9.5 (§09-security-model.md). MessagePack has no canonical form standard — field ordering varies by library, so it cannot guarantee byte-identical output across implementations; JCS provides a formal canonicalization standard that can. This ensures that independent implementations produce identical byte representations for the same extension contents. JCS serializes a number as an IEEE 754 double (RFC 8785 §3.2.2.3), so the creator MUST reject a `creation_timestamp_secs` or a `ttl_secs` above 2^53 − 1, and a member MUST reject an extension that carries one, or a `binding_epoch` or `governance_epoch` above 2^53 − 1, or a `context_update_run` other than 0 or 1. A `ttl_secs` of none serializes as JSON `null`. The four byte-string members of §5.16.3, `genesis_hash`, `context_leaf_key`, `join_key_hash`, and `operator_set_hash`, each serialize as a JSON string holding the lowercase hexadecimal form of their bytes, two characters per byte, and a member rejects an extension that writes one in any other form, so two implementations produce one GroupContext. `context_id` serializes as a JSON string holding its text form (§5.16.6), and `creator_did` and a present `governance_actor` each as a JSON string holding the identifier's 56-byte text form (`03-identity.md` §3.1). `governance_policy_hash`, `ceiling_hash`, `economic_policy_hash`, `governance_state_hash`, `log_head_hash`, `key_positions_hash`, and a present `parent_governance_hash` each serialize as a JSON string holding the lowercase hexadecimal form of their 32 bytes. Every integer member serializes as a JSON number, an absent `Option` member as `null`, and `parent_context_ids` as a JSON array of context identifier strings in ascending order of their UTF-8 bytes. A member rejects an extension that writes any member in another form.

**Creation timestamp.** `creation_timestamp_secs` is a genesis fact. It equals the genesis record's `created_at_secs`, which every operator signed (§5.16.6); the `ContextCreated` leaf carries it as its `timestamp`, and no Commit changes it. A member uses it twice: as `T0`, the base of the pseudonym rotation schedule (§9.10.4.1 of the security-model spec), and as the base of the TTL deadline (§5.10). The extension commits `creation_timestamp_secs` because a joiner installs it from the group it joins and from no field an `InvitationBundle` carries (rule 9). A false `T0` would make the joiner rotate at boundaries no other member uses, so a node could link the joiner's subscriptions across rotations by their timing. A false creation timestamp would also move the joiner's TTL deadline, which decides when the joiner closes the context and destroys its keys (§5.10).

**Context epoch.** A suite move (§5.16.8) gives a context a new MLS group, whose MLS epochs start again from 0. A context epoch does not: it is the group's `epoch_base` plus its MLS epoch. `epoch_base` is 0 in a context's first group, so the two are equal until a first suite move, and no Commit changes it. Every epoch number of a context's group that SCP stores, signs, compares, counts or places in additional data is a context epoch, whether or not the rule that names it says so. The one exception is a field of an RFC 9420 structure, which holds the MLS epoch. Among the fields this covers are `binding_epoch`, `contested_since`, `pending_since` and `recovered_at` in this extension, a sender key's bound epoch, `last_known_epoch` in a `ResetRequest`, `mls_epoch` in a checkpoint snapshot, the `epoch` of an `InnerEnvelope`, and the `epoch` in a governance leaf block's additional data. A receiver that decrypts an MLS message adds its group's `epoch_base` to the message's MLS epoch before it compares the result with any of them. A member rejects an extension whose `epoch_base` exceeds 2^53 − 1, and the field adds at most 30 bytes to the extension's JCS form.

**Governance epoch.** A member's Commit acts as the identity its committer's leaf binds, and an executing Commit as its proposer; no other Commit that a context leaf authors has an acting identity. A Commit whose acting identity differs from `governance_actor` adds one to `governance_epoch` and sets `governance_actor` to that identity, and every other Commit leaves both unchanged. Both are 0 and `null` at founding. A running context orders every Commit, so it could expire a proposal with Commits of its own; under this rule neither it nor any one member advances `governance_epoch` without a Commit that acts as another identity. Proposal and vote expiry count `governance_epoch` (§5.9.1).

**Context update run.** `context_update_run` is 1 after an Update of the context leaf alone (§5.16.3, "Replacement") and 0 after every other Commit. Every member rejects an Update of the context leaf alone whose sending epoch's `context_update_run` is 1, unless its chain holds a move record or a host-change record (§5.16.3) after the Commit that set it to 1. So no two such Updates are consecutive unless a move or a host change, which a running context answers by replacing its context leaf, lies between them.

**TTL and promotion policy.** `ttl_secs` and `promotion_policy` are genesis facts. The creator sets `ttl_secs` to the context's `ttl` in seconds, or none when the context has no TTL, and `promotion_policy` to the context's promotion policy, and no Commit changes either (rule 11). A context's `ttl` is a whole number of seconds: the creator rejects a `ttl` with a fractional part. Every member reads the TTL-deadline base from `ttl_secs` (§5.10), and every receiver of a `PromoteContext` Commit reads the promotion policy from `promotion_policy` (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6). The extension commits them for the reason it commits `creation_timestamp_secs`, so a joiner holds the `ttl` and promotion policy every other member holds. A false `ttl` would move the joiner's TTL deadline, so the joiner would reject every honest `ExtendTtl` Commit, whose derived `old_deadline_unix` differs from its own, and would destroy its keys at a time no other member does. A false promotion policy would make the joiner accept or reject a `PromoteContext` Commit that every other member rejects or accepts. The two fields add at most 49 bytes to the extension's JCS form: `,"promotion_policy":1` is 21 bytes and `,"ttl_secs":9007199254740991` is 28.

**Context mode.** `context_mode` is a genesis fact: 0 for an encrypted context, 1 for a broadcast context's authors group (§5.14.13), and no Commit changes it (rule 11). A receiver reads the mode from it, because the mode decides whether an `AddMember` must name a `messages:write` role and whether a `ChangeRole` or a `RevokeAccess` removes an author's leaf (`07-trust-validation-and-capabilities.md` §7.3.1.1 steps 1.6 and 2), so a joiner reads the mode every other member reads. The field adds 17 bytes to the extension's JCS form: `,"context_mode":1`. ADR-066 decision 38 adds it, reversing decision 34.

**Governance policy.** `governance_policy` is the context's current governance configuration, a value of the `GovernanceModelConfig` type that ADR-031 §2 defines: `SingleAdmin` with `admin_did`; `Threshold` with `signers`, `threshold`, and `voting_window_secs`; `Majority` with `voting_window_secs` and `min_participation_bps`; or `Unanimity` with `voting_window_secs`. Its RFC 8785 form is a JSON object with one member, named for the variant, whose value is an object holding the variant's fields, for example `{"Threshold":{"signers":["did:…","did:…"],"threshold":2,"voting_window_secs":86400}}`. Each identifier is a JSON string holding its 56-byte text form (`03-identity.md` §3.1). `signers` names each signer once, in ascending order of the UTF-8 bytes of those strings: the creator writes it in that order, and a member rejects a bundle or snapshot whose governance policy repeats a signer or lists signers out of that order. At creation, `admin_did` is the `creator_did`. Five actions change the governance policy, and no other action does: `TransferAdmin` sets `admin_did`; `AddSigner` adds an identifier to `signers` and `RemoveSigner` removes one; `ModifyThreshold` sets `threshold`; and `ReconfigureGovernance` removes an identifier from `signers` for each `RemoveInactiveSigner` and sets `threshold` for a `ReduceThreshold`. So a Commit changes `governance_policy_hash` only when its derived leaves execute one of these five actions (rule 11). The governance policy holds no list that membership determines, because the voters of `Majority` and `Unanimity` are the members that hold `GovernanceVote` (ADR-031 §2). Adding or removing a member, a `ChangeRole`, including one that grants or removes `GovernanceVote`, and a `ResetMember` therefore leave the hash unchanged. A signer who leaves the context or is removed from it stays in `signers`, ineligible to vote, until a `RemoveSigner` or a `RemoveInactiveSigner` removes it (ADR-031 §2 and §10), so a removal from the context changes no signer list. Under `SingleAdmin` the hash commits the current admin, and rule 8 separately pins the genesis creator. A member keeps one copy of `signers` and `threshold`, this governance policy, and its governance engine keeps none: who may propose, vote or withdraw a vote, the tally, the eligible voters, and a checkpoint's cosignature requirement all read both from the governance policy in effect, so an executed `AddSigner`, `RemoveSigner`, `ModifyThreshold` or `ReconfigureGovernance` applies from the next decision on. A signer counts in each of those decisions only while it is a member. Each pending proposal drops the votes of a signer that a `RemoveSigner` or a `RemoveInactiveSigner` removes, and the votes of a member that leaves or is removed from the context. Context creation rejects a `Threshold` governance policy that repeats a signer, names more than 64 signers (`09-security-model.md` §9.18.6), or sets `threshold` outside 1 to the number of signers, the same rules under which a member rejects a bundle or snapshot.

**Economic policy.** `economic_policy_hash` is the SHA-256 of the RFC 8785 form of the context's economic policy in effect, the `economic_policy` of the governance state of `07-trust-validation-and-capabilities.md` §7.3.1.1: the `19-economic-governance.md` §19.3 `EconomicPolicy` object in the form §5.12.3.5's general rules give it at every epoch, whose RFC 8785 bytes the ADR-030 snapshot holds in its `economic_policy` field. A context with no economic policy hashes the 4 bytes `null`, the RFC 8785 form of an absent value, so the field always holds 32 bytes, and no `EconomicPolicy`, which serializes as a JSON object, has the same hash input. At creation the hash covers the genesis `economic_policy` of the context parameters. Only the Commit that executes a `SetEconomicPolicy` changes it (rule 11), and the earlier Commit that records that proposal does not. The extension commits the policy because the policy in effect sets the price every member charges (`19-economic-governance.md` §19.4). Without the hash, a joiner would take the current policy from a checkpoint snapshot and the leaves after it, and a `GovernanceActionExecuted` leaf of a `SetEconomicPolicy` that the adding committer forged after the latest checkpoint carries no approvals the joiner could check, so the adding committer alone could set the joiner's price. Every member validated the Commit that set the committed hash, so the hash is not one member's word.

**Governance state.** `governance_state_hash` is the SHA-256 of the RFC 8785 form of a JSON object with ten members, `members`, `memory_scope`, `node_list`, `outlet_policy`, `outlets`, `pseudonym_rotation`, `roles`, `ttl_deadline`, `ucan_revocations`, and `voters`. `members` is an array holding, for every member of the context once, a two-element array of the member's identifier and the name of the role §5.5 assigns it. `voters` is an array of the identifiers of the members that hold `GovernanceVote` under `07-trust-validation-and-capabilities.md` §7.2.2. `roles` is an array holding, for each `RoleDefinition` that the `roles` field of the context's genesis `ContextParams` lists (ADR-008, §5.5.1 "Custom roles"), a two-element array of the role name and the array of the role's capabilities, each capability in the form `canonical_json_jcs(capability_ceiling)` gives it (rule 4). `outlet_policy` is the outlet registration policy in effect (§5.4, "Registration and its policy"), the object `{"rules":[…]}` whose array holds each rule in the order of §5.12.3.5 general rule 7, each as an object with the ten members `capabilities_any`, `changes`, `dynamic_price`, `kinds`, `operator_not_in`, `payee_differs`, `price_above`, `reads_any`, `requires`, and `updated_fields`: each list is an array of strings in ascending order of their UTF-8 bytes, each enum value its variant name, `reads_any` a number, `price_above` null or `{"amount":a,"currency":s}`, where `a` is the `Amount` as a JSON string of the ASCII digits `0` to `9` with no sign, no exponent, and no leading zero except in the amount zero, which is `"0"`, the human-readable wire form of ADR-060, because an `Amount` is a `u64` that a JSON number cannot carry exactly above 2^53, `operator_not_in` null or an array of identifiers, and `requires` `"Vote"` or `{"Role":[…]}` with the role names in ascending order. `outlets` is the registered outlets of `07-trust-validation-and-capabilities.md` §7.3.1.1, `pseudonym_rotation` is the pseudonym rotation policy in effect (`09-security-model.md` §9.10.4.1), and `memory_scope` is the memory scope in effect (§5.11), each in the form of its §5.12.3.5 row. `node_list` is the node list in force (`09-security-model.md` §9.6.3, "The list and its change"), in the form of its §5.12.3.5 row, each array in strictly ascending order of the URLs' bytes. `ttl_deadline` is the `ttl_deadline` of §7.3.1.1 as a JSON number, or `null` for a context with no TTL or a promoted one. `ucan_revocations` is the `ucan_revocations` set of §7.3.1.1 as an array holding each revoked token's CID once, as a JSON string of its base32lower text form (ADR-030 `ContextStateSnapshot`), in ascending order of those strings' UTF-8 bytes. Each identifier is a JSON string holding its 56-byte text form (`03-identity.md` §3.1), and each role name is a JSON string. `members` and `voters` are in ascending order of the UTF-8 bytes of the identifier strings, `roles` in ascending order of the UTF-8 bytes of the role names, and each role's capabilities in ascending order of the UTF-8 bytes of their RFC 8785 forms, because RFC 8785 sorts the members of an object but not the elements of an array; a member rejects a value that repeats an identifier, a role name, or a capability, or lists one out of its order. A member also rejects a value that no governance state yields: a role name the `roles` row of §5.12.3.5 refuses, a `members` entry whose role is neither a built-in role nor a role of `roles`, a voter that `members` does not hold, a `pseudonym_rotation` that fails the validity criterion of `09-security-model.md` §9.10.4.1, and a `ucan_revocations` entry that is not the text form of a CID of `09-security-model.md` §9.5.2 "UCAN CID computation". A custom role's capability has one rule 4 form, which names that capability and no other, so a creator refuses a custom role holding a capability whose form names another capability or none. For example, `{"members":[["did:…","admin"],["did:…","member"]],"memory_scope":"Full","node_list":null,"outlet_policy":{"rules":[{"capabilities_any":[],"changes":[],"dynamic_price":false,"kinds":["Action"],"operator_not_in":null,"payee_differs":false,"price_above":null,"reads_any":0,"requires":"Vote","updated_fields":[]}]},"outlets":["9faa…"],"pseudonym_rotation":null,"roles":[["reviewer",[…]]],"ttl_deadline":1700003600,"ucan_revocations":["bafy…"],"voters":["did:…"]}`. The value is the membership, the roles, the role definitions, the voters, the outlet registration policy, the registered outlets, the pseudonym rotation policy, the memory scope, the node list, the TTL deadline, and the revoked tokens of the governance state of `07-trust-validation-and-capabilities.md` §7.3.1.1, and the ADR-030 checkpoint snapshot holds the whole object as its `governance_state` field (ADR-030 §1 amendment). At epoch 0 the hash covers an empty membership, and from the founding Commit it covers the membership that Commit's `MemberJoined` leaves establish (§5.16.6, "Founding region"), the genesis role definitions, the genesis outlet registration policy, the outlets the founding region registers, the genesis pseudonym rotation policy, memory scope and node list, the genesis TTL deadline (§5.10, "Deadline base"), and no revoked token. No `GovernanceAction` defines, changes, or removes a role definition (ADR-031 §3), so every member holds, for the context's life, the built-in roles of the context's mode (§5.5.1) and the genesis definitions. A Commit changes the hash only when its derived leaves change the membership, a member's role, the set of members holding `GovernanceVote`, the outlet registration policy, the registered outlets, the pseudonym rotation policy, the memory scope, the node list, the TTL deadline, or the revoked tokens (rule 11). The following are indicators, not the definition: a `MemberJoined` leaf, a `MemberLeft` leaf, an `OutletRegistered`, `OutletUpdated` or `OutletRemoved` leaf, a `TTLExtended` leaf, a `TokenRevoked` leaf, and the `GovernanceActionExecuted` leaf of an executed `ChangeRole`, `SetOutletRegistrationPolicy`, `ModifyPseudonymRotationPolicy`, `SetNodeList` or `PromoteContext`. A `MemberReset` leaf changes none of these, so a Commit whose only derived leaves are `MemberReset` leaves leaves the hash unchanged. Alec ruled on 2026-10-20 that the extension commits this digest (ADR-066 decision 25). Before that ruling, a member that rebuilt from a checkpoint took the voters that count the checkpoint's quorum from a walk over every earlier checkpoint, and a walk that met a checkpoint signed by a key its signer later marked `Compromised` could not verify it, so one old compromised key could keep every later joiner from rebuilding (ADR-066 decision 23). Every member validated the Commit that set the committed hash, so the hash is not one member's word. The value holds `voters` beside the roles because Alec's ruling names members, roles, and voters (ADR-066 decision 25). It holds the role definitions because a joiner checks its baseline's role definitions against it, and definitions that keep the committed voters but give a role another capability, such as `member:invite`, would give the joiner rights no other member grants (ADR-066 decision 29). It holds the outlet registration policy so that a joiner decides which registrations need a vote as every other member does (ADR-066 decision 31). It holds the registered outlets, the pseudonym rotation policy, the memory scope, the node list and the TTL deadline because a joiner takes every governed field's current value from its baseline under a hash the extension carries (§5.12.3.5), and governance changes each of them. It holds the revoked tokens because a joiner refuses a capability exercise under a revoked token from its join, as every member does (§7.3.1.1), and takes that set from its baseline under this hash. Under `Threshold`, the eligible voters are the members of `signers`, which `governance_policy_hash` commits, that `voters` names. The field adds 91 bytes to the extension's JCS form: `,"governance_state_hash":` is 25 bytes, and the value's 64 hexadecimal characters with their two quotation marks are 66.

**Log head.** `log_head_hash` is SHA-256(BE64(`count`) ‖ `merkle_root` ‖ `head`), where `count` is the number of leaves in the context's commit-ordered event log, the leaves whose `sequence` and `prev_hash` `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6 sets; `merkle_root` is the RFC 6962 root of those leaves (§7.3.1 of that spec); and `head` is the leaf hash of the last of them. The preimage is exactly the 72-byte body of the `scp_event_log_head` extension (`0xFF04`, `09-security-model.md` §9.18.7), with no domain separator, as Alec's formula has none. At creation the hash covers the log after the leaves the creator appends at group creation. Every Commit whose block carries a leaf changes it, and a Commit with an empty block does not (rule 11). Alec ruled on 2026-10-20 that the extension commits this hash (ADR-066 decision 27). A joiner, a running context in `Import` or `Resume` mode (§5.16.2, "Start"), and a restarted member client (§5.16.7, "Restart") check the log they rebuild or hold against it (rule 14), and accept every leaf of that log by its inclusion under the committed head, with no leaf signature to verify and no checkpoint quorum to count: before it merged each Commit that appended a leaf, every member validated that Commit, a checkpoint Commit's quorum and signatures included, and recomputed the head it commits. Before that ruling, a joiner took the log head from the `0xFF04` extension, which only the adding committer's GroupInfo signature covers, so the adding committer alone could append forged leaves after the latest checkpoint. The field adds 83 bytes to the extension's JCS form: `,"log_head_hash":` is 17 bytes, and the value 66. The value is a hash, so a node learns nothing from it.

**Binding epoch.** `binding_epoch` is the context epoch that the context's latest binding Commit created, or 0 when no Commit has bound a rotation. A binding Commit is the executing Commit of a `RevokeAccess` with `Read` or `Both`, or of a `RotateContentKeys` (`09-security-model.md` §9.16.10). The creator writes 0, and only a binding Commit changes the field, to the epoch that Commit creates (rule 11). A receiver rejects an application message sent under a sender key bound below the latest binding epoch at or before the message's epoch, and learns each binding epoch by merging its Commit (§9.16.10). A member that joins by Welcome merged none of the binding Commits before its entry, and a running context in `Import` mode merged none of them on its new computer. Each therefore installs the latest of them from `binding_epoch` (rule 15); without the field, a Welcome joiner would accept a message sent after a revocation under a key the revoked identity holds. The field adds at most 33 bytes to the extension's JCS form, `,"binding_epoch":` and up to 16 digits. The architect agent designed it (ADR-066 decision 39).

**Running-context fields.** `genesis_hash`, `context_leaf_index`, `context_leaf_key`, `join_key_hash`, and `operator_set_hash` are the group context fields of §5.16.3. `genesis_hash` is a genesis fact that no Commit changes (rule 11), and a suite move's new group carries it unchanged. Only a Commit that a context leaf authors changes `context_leaf_index`, `context_leaf_key`, `join_key_hash`, or `operator_set_hash` (§5.16.3, "Reserved fields"), and no Commit rotates the join-time key (§5.16.7, "Join-time key"); only a suite move draws a new one (§5.16.8). A move or a host change leaves every one of these fields unchanged except as a context-leaf replacement sets them (§5.16.3, "Replacement").

**Key positions.** `key_positions_hash` is the SHA-256, with no domain separator (as with this extension's other hashes), of the RFC 8785 form of `positions`. `positions` holds one element per recorded key position, in ascending order of the UTF-8 bytes of the identifier's text form (`09-security-model.md` §9.7.4.2 R13). Each element is `[identifier, heads, contested_since, presented, pending_since, staged_by, recovered_at, reseat]`. `heads` and `presented` are arrays of `[seq, event_digest_hex]` in ascending order of `event_digest_hex`, which is the ascending byte order of the digests. Digests are lowercase hex. `contested_since` and `pending_since` are each an epoch number or `null`. `staged_by` is an identifier's text form or `null`, and it is present exactly when `pending_since` is. `recovered_at` is `[epoch, seq, event_digest_hex]` or `null`. After an advance that leaves the position Linear, it names the latest `RootRecovery` on the position's sole head chain and the epoch of the state that the Commit recording it created, or is `null` when that chain holds none. An advance that leaves the position Contested leaves it unchanged (`09-security-model.md` §9.7.1). `reseat` is `[request_seq, count, open, leaf_index]`, two unsigned integers, a boolean, and an unsigned integer or `null`, or is `null` (`09-security-model.md` §9.7.1, "A newer request supersedes"). Every integer of an element (each `seq` in `heads` and `presented`, `contested_since`, `pending_since`, the `epoch` and `seq` of `recovered_at`, and the `request_seq`, `count` and a non-null `leaf_index` of `reseat`) is at most 2^53 − 1, the bound the serialization paragraph of this section applies to `binding_epoch` and `governance_epoch`. Every member rejects a Commit whose advances or seating would record a larger one (`09-security-model.md` §9.7.1), and check 2 of §5.16.7 "Re-seat" refuses a re-seat request (§5.12.3.4) whose `request_seq` exceeds it.

**Extension type ID.** `0xFF02` is in the IANA private-use range for MLS extension types (`0xFF00`-`0xFFFF`), as defined in RFC 9420 Section 17.3. If SCP registers with IANA in the future, the extension type ID will transition to an assigned value. SDKs MUST accept both the private-use ID and any future assigned ID during a transition period.

**The type names the rule set.** `0xFF02` is SCP/1's context extension type, and its rules are the SCP/1 verdict rules. Every group lists `0xFF01` and `0xFF02` as extension types, and `0xF000` as a proposal type, in its `RequiredCapabilities` extension, and every leaf lists them in its capabilities. MLS admits no leaf that does not (RFC 9420 §7.3 and §11.1). A GroupContext carries exactly one context extension type of a known rule set. A member runs the verdict rules of that type. It refuses a group that carries no type it implements, or more than one type (`13-versioning-and-protocol-evolution.md` §13.7.4).

**Validation rules:**

1. The `ScpContextExtension` with type ID `0xFF02` MUST be present in the `group_context.extensions` of every SCP MLS group. MLS groups without this extension are not SCP contexts and MUST be rejected. An extension that omits a field of `ScpContextExtension`, including `creation_timestamp_secs`, is not a valid `0xFF02` extension, so the SDK MUST reject the MLS group as it rejects a group without the extension.
2. The `context_id` in the extension MUST match the context ID in the context's metadata and event log.
3. The `governance_policy_hash` MUST match `SHA-256(canonical_json_jcs(governance_policy))` computed from the context's current governance policy, as "Governance policy" above defines it, which only a Commit that rule 11 permits changes.
4. The `ceiling_hash` MUST match `SHA-256(canonical_json_jcs(capability_ceiling))` computed from the context's current capability ceiling, which only a Commit that rule 11 permits changes. `capability_ceiling`'s RFC 8785 form is a JSON array that holds each ceiling entry once, as a JSON string in the colon form of the §5.3.1 table and the §5.3.1.1 grammar, never a canonical UCAN form, in ascending order of the strings' UTF-8 bytes. A creator writes it in that order, and a member rejects a ceiling that repeats an entry or lists one out of that order. A Welcome joiner checks rules 3 and 4 against the governance policy and ceiling of its baseline (§5.16.6), not against the bundle's genesis `context_params`, and grants no right until both match. A running context in `Import` or `Resume` mode and a restarted member client check them against the governance policy and ceiling of the state they load, and not against the genesis `context_params`, which can still hold the genesis values. Rule 10 alone reads those context parameters, for `ttl` and the promotion policy, rule 12 checks the economic policy the same way rule 4 checks the ceiling, rule 13 checks the ten-member value "Governance state" above defines, and rule 14 checks the log head.
5. For child contexts: `parent_context_ids` MUST be non-empty and sorted lexicographically. `parent_governance_hash` MUST be present and equal SHA-256 of the RFC 8785 form of the `parents` member of the genesis `c` (§5.12.3.5), and `parent_context_ids` MUST list exactly that member's `context_id` values, in ascending byte order.
6. For root contexts: `parent_context_ids` MUST be empty. `parent_governance_hash` MUST be `None`.
7. Any mismatch between the extension contents and the context's metadata is a protocol violation. The SDK MUST reject the MLS group and report the discrepancy.
8. The `creator_did` in the extension MUST match the `creator_did` the joiner is asked to install as the context's creator/admin — the bundle's `creator_did` on a Welcome-based join (§5.12.3), or the `creator` of its context's genesis record (§5.16.6) for a running context in `Import` or `Resume` mode and for a restarted member client. Every joiner also checks that it equals the `creator` of the genesis record it verified (§5.16.6 check 6). A mismatch means the presented creator is not the party the group cryptographically committed at creation; the SDK MUST reject the MLS group **before** installing any authority (governance engine, admin set) for that creator. This binding pins the **genesis** creator (the initial `SingleAdmin` admin); an admin transfer changes the governance policy's `admin_did`, and with it `governance_policy_hash` (rule 11), and never changes `creator_did`. This rule is the cryptographic anchor of the creator's identity: an `InvitationBundle` carries no signature over `creator_did`, so the joiner installs no creator that the group did not commit. Under `SingleAdmin`, rule 3 also commits the current admin, because the governance policy holds `admin_did`.
9. On a Welcome-based join (§5.12.3), the member, and a running context in `Import` or `Resume` mode and a restarted member client, MUST install the committed `creation_timestamp_secs` as `T0` (§9.10.4.1 of the security-model spec) and as the base of the TTL deadline (§5.10). A Welcome joiner also checks that it equals the genesis record's `created_at_secs` (§5.16.6 check 6). The member MUST NOT take either value from an `InvitationBundle` field, from a snapshot field, or from its own clock. Loaded state whose recorded creation timestamp differs from the committed `creation_timestamp_secs` is a mismatch under rule 7. The member MUST also reject an extension whose `creation_timestamp_secs` lies later than its own clock plus the 5-minute future bound of §9.8.2 of the security-model spec, because a creator that commits a future creation timestamp would delay every member's TTL deadline, and with it the key destruction of §5.10, past the TTL the members consented to.
10. The extension's `ttl_secs` MUST equal the `ttl` parsed from the genesis `c` the member is asked to install (§5.12.3.5), in seconds, and be none exactly when that `ttl` is none, and its `promotion_policy` MUST equal their promotion policy. This holds for the bundle's `context_params` bytes on a Welcome-based join (§5.12.3), and, for a running context in `Import` or `Resume` mode and a restarted member client, for the genesis `context_params` bytes it holds, whose SHA-256 it first checks against the `params_hash` of its context's genesis record. A mismatch is a protocol violation under rule 7, so the SDK MUST reject the MLS group before it installs any governance engine, admin set, or TTL timer. The member MUST install the TTL-deadline base from `ttl_secs` and the promotion policy from `promotion_policy`, and MUST NOT take either from an `InvitationBundle` field or a snapshot field. A governed `ttl` a bundle or snapshot carries that is present MUST equal `ttl_secs`. A governed `ttl` that is absent while `ttl_secs` is present always fails in a context whose `promotion_policy` is 0, under the same rejection. In a context whose `promotion_policy` is 1 it is accepted when the governance state that rule 13's `governance_state_hash` commits records the promotion (§5.10); state received from another party, a bundle or an imported snapshot, is accepted only on that record, while a member's own sealed state, which records the promotion that member executed, is accepted on its restore. Its `context_mode` MUST equal the mode those context parameters name, 0 for `Encrypted` and 1 for `Broadcast`, under the same rejection, and the member MUST install the mode from `context_mode` (ADR-066 decision 38, which reverses decision 34).
11. A Commit changes the extension only as its own leaves require. Before it merges a Commit, a receiver derives the expected extension: the `0xFF02` extension in its group context, with `governance_policy_hash`, `ceiling_hash`, `economic_policy_hash`, and `governance_state_hash` recomputed from the governance policy, capability ceiling, economic policy, membership, roles, role definitions, voters, outlet registration policy, registered outlets, pseudonym rotation policy, memory scope, node list, TTL deadline, and revoked tokens that result from applying to its state the leaves the Commit carries, which `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6 derives, and `log_head_hash` recomputed from its commit-ordered event log with those leaves appended, and `binding_epoch` set to the epoch the Commit creates when the Commit is a binding Commit ("Binding epoch" above), and `key_positions_hash` recomputed from the key positions that result from applying the Commit's `KeyHistoryAdvance`s, its Adds, and its change to a `reseat` field ("Key positions" above, rule 17; `09-security-model.md` §9.7.1, "A newer request supersedes"). `governance_epoch` and `governance_actor` change as "Governance epoch" states, and `context_update_run` as "Context update run" states. For a Commit that a context leaf authors, the expected extension also carries `context_leaf_index` and `context_leaf_key` as that Commit's context-leaf replacement sets them, and `operator_set_hash` computed over the operator set and host assignments in force at that Commit's position (§5.16.4); an operator change, which would change the operator set, is held (§5.16.3, §5.16.4); for every other Commit those three fields are unchanged. Every Commit except the ReInit Commit of a suite move (§5.16.8), in which RFC 9420 §12.2 allows no second proposal, MUST carry exactly one GroupContextExtensions proposal, whose extensions are those of the receiver's group context with the `0xFF02` extension's data replaced by the JCS bytes of the expected extension, even when the expected extension equals the current one (ADR-066 decision 32). A receiver MUST reject any other Commit before it merges, and a running context refuses one with reason 11 (§5.16.5). A committer builds exactly the expected proposal. Every GroupContextExtensions proposal carries the group's `RequiredCapabilities` extension unchanged, and exactly one context extension type of a known rule set. A receiver rejects a proposal that does otherwise. Every other field, `context_id`, `genesis_hash`, `epoch_base`, `creator_did`, `creation_timestamp_secs`, `ttl_secs`, `promotion_policy`, `context_mode`, `ceiling_policy`, `parent_context_ids`, and `parent_governance_hash`, is therefore a fact no Commit changes, fixed at genesis or, for `epoch_base`, when its group is created, as the ceiling policy (§5.3), the parent governance configuration (§5.13.4), and the promotion policy (ADR-018) require. The governance policy hash changes only in a Commit whose derived leaves execute `TransferAdmin`, `AddSigner`, `RemoveSigner`, `ModifyThreshold`, or `ReconfigureGovernance` ("Governance policy" above), the ceiling hash only in the Commit that executes a `ModifyCeiling` under `governed`, from which the new ceiling is in effect (§5.3.2), the economic policy hash only in the Commit that executes a `SetEconomicPolicy`, from which the new policy is in effect (`19-economic-governance.md` §19.3), the governance state hash only in a Commit whose derived leaves change a member of the value "Governance state" above defines, the log head hash in every Commit whose block carries a leaf ("Log head" above), and the binding epoch only in a binding Commit ("Binding epoch" above). A Commit with an empty block carries the proposal with its extensions unchanged, so a node cannot tell it from a leaf-bearing Commit by the proposals it carries, and `09-security-model.md` §9.10.3 pads every Commit's content to a multiple of `COMMIT_PADDING_MULTIPLE`. A Commit that carries a GroupContextExtensions proposal also carries an UpdatePath (RFC 9420 §12.4 and the "Path Required" column of §17.4), so every Commit but the ReInit Commit of a suite move does. The earlier Commit that records a `ModifyCeiling`, a `SetEconomicPolicy` or a `SetNodeList`, whose only derived leaf is its `GovernanceProposalRecorded` leaf, changes `log_head_hash` and no other hash, except `key_positions_hash` when the Commit is a re-seated leaf's first Commit (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6). Together with rule 10, this keeps every member's TTL base and promotion policy equal.
12. The `economic_policy_hash` MUST match the hash "Economic policy" above defines, computed from the context's economic policy in effect, which only a Commit that rule 11 permits changes. A Welcome joiner, a re-seated member included, checks it against the `economic_policy` of its baseline (§5.16.6), and a running context in `Import` or `Resume` mode and a restarted member client against the economic policy of the state they load, and never against the `economic_policy` of the bundle's or the genesis context parameters, which hold the genesis value. A mismatch is a protocol violation under rule 7, so the member MUST reject the MLS group before it installs any governance engine, admin set, or TTL timer, as rule 10 requires, and grants no right.
13. The `governance_state_hash` MUST match the hash "Governance state" above defines, computed from the context's current membership, roles, role definitions, voters, outlet registration policy, registered outlets, pseudonym rotation policy, memory scope, TTL deadline, and revoked tokens, which only a Commit that rule 11 permits changes. A Welcome joiner, a re-seated member included, checks it against the membership, roles, voters, outlet registration policy, registered outlets, pseudonym rotation policy, memory scope, TTL deadline, and revoked tokens of its baseline's `governance_state` and the role definitions that the `roles` parsed from the bundle's `context_params` bytes give (§5.12.3.5, §5.16.6), and a running context in `Import` or `Resume` mode and a restarted member client against those of the state they load, with the role definitions that the `roles` parsed from the genesis `context_params` bytes give, and never against the membership of the bundle's or the genesis context parameters. A member derives `voters` under `07-trust-validation-and-capabilities.md` §7.2.2's capability rule from its roles, role definitions, signer set, full blocks, suspensions, and ceiling in effect, so a `ModifyCeiling` that adds or removes `GovernanceVote` changes `voters`. It checks roles and role definitions as part of the value, so role definitions other than the genesis definitions every other member holds fail this rule, whatever voter set they give. A mismatch is a protocol violation under rule 7, so the member MUST reject the MLS group before it installs any governance engine, admin set, or TTL timer, as rule 10 requires, and grants no right. In an encrypted context the member counts no checkpoint quorum: it adopts a checkpoint by its inclusion under the committed log head (rule 14).
14. The `log_head_hash` MUST match the hash "Log head" above defines, computed from the context's commit-ordered event log, which every Commit whose block carries a leaf changes (rule 11). A Welcome joiner, a re-seated member included, reads the `scp_event_log_head` extension (`0xFF04`) only from the GroupInfo whose signature it verified, and checks that the SHA-256 of its 72-byte body equals the committed `log_head_hash`. It holds the commit-ordered log from its join onward (§5.16.7, "What it keeps"), and it accepts an earlier leaf only by an RFC 6962 inclusion proof against that body's Merkle root. A running context in `Import` or `Resume` mode and a restarted member client check the leaf count, Merkle root, and last leaf hash of the log they load against the committed value of the group state they load. A log that a prune shortened passes this check unchanged, because a prune keeps the log's leaf count, Merkle root, and last leaf hash (`17-persistence-and-storage.md` §17.3, "Pruning keeps the root"). Each of them accepts a leaf of that log by its inclusion alone, an RFC 6962 inclusion proof against the committed root or the `prev_hash` chain back from the committed head, and verifies no leaf signature and counts no checkpoint quorum (ADR-030 §5, as ADR-066 decision 27 amends it). Separately, a joiner and a running context in `Import` mode apply rule 17's `key_positions_hash` check and the tree-installer paragraph of `09-security-model.md` §9.7.1 before they install the group. A mismatch is a protocol violation under rule 7, so the member MUST reject the MLS group before it installs any governance engine, admin set, or TTL timer, as rule 10 requires, and grants no right.
15. On a Welcome-based join (§5.12.3), a re-seat included, the member, and a running context in `Import` or `Resume` mode and a restarted member client, MUST add the committed `binding_epoch` to the binding epochs it holds (`09-security-model.md` §9.16.10), and MUST NOT take it from a bundle or a snapshot field. A Welcome joiner holds none and installs the committed one. A running context in `Import` or `Resume` mode and a restarted member client keep every binding epoch the state they load holds, so a message sent before the latest binding Commit is still checked against the boundary in force when it was sent. A member that merged a binding Commit reads the epoch from that Commit, and the committed field equals it under rule 11.
16. Withdrawn 2026-11-02. The rule checked the `merge_state_hash` field, which no longer exists: a running context appends one Commit per epoch to one chain (§5.16.2 item 1), so no merge state remains for it to commit.
17. The `key_positions_hash` MUST match the hash "Key positions" above defines. A Welcome joiner, a re-seated member included, checks it against its baseline's `key_positions` (§5.16.6). It then fetches the chain of every held position from nodes by its recorded digests, through the fork point for a Contested position. It reads no event beyond a recorded `seq`, verifies each chain, and re-ranks the heads under R6. It verifies each Contested position's branch frames, which arrive with the group state, from those bytes alone (`09-security-model.md` §9.7.1, 'a member that installs a tree it did not build'). A running context in `Import` or `Resume` mode and a restarted member client check the hash against the positions they load, and fetch any held chain they lack. A mismatch is a protocol violation under rule 7.

**Implementation status.** RCTX-012 implements the extension with every member above, the rule 11 derivation of `genesis_hash`, `context_leaf_index`, `context_leaf_key`, `join_key_hash`, `operator_set_hash`, `governance_epoch`, `governance_actor` and `context_update_run`, and the check that rejects a Commit whose committed values of those eight fields differ from the derived ones; RCTX-017 makes the running context write the extension at founding, and RCTX-032 makes the member client run the check. Until PQ-015 of `.docs/prds/post-quantum.json`, the extension carries `context_leaf_key` in the P-256 form the code holds host keys in today, the 33-byte compressed host key, in place of its 32-byte `key_id`. SCP-338 implements `ttl_secs`, `promotion_policy`, `context_mode`, rule 10, and the genesis-field half of rule 11: the shipped member creator writes the three fields until RCTX-043 deletes it, a Welcome joiner, an importer, and a restorer check rule 10 before they install anything, and a committer and a receiver refuse before merge a GroupContextExtensions proposal that omits `0xFF02`, changes a genesis field, changes the `RequiredCapabilities` extension, or carries a context extension type of no known rule set. No member checks rule 13 yet, so a member refuses an absent governed `ttl` while `ttl_secs` is present in state received from another party whatever the `promotion_policy`, and a promoted context cannot be joined or imported; a member's own restore and actor respawn accept that state in a context whose `promotion_policy` is 1. RCTX-017 replaces both with the comparison against the committed governance state's record of the promotion. The running context writes them at founding in RCTX-017 of `.docs/prds/running-context.json`, and SCP-349 writes `context_mode` 1 for a broadcast context's authors group. No production path runs the state check (`verify_state`) yet: RCTX-050 and RCTX-051 call it. SCP-329 (execution in the running context) and SCP-330 (the receivers) implement the hash updates of rule 11 and the rule that every Commit carries exactly one GroupContextExtensions proposal, and RCTX-035 the joiner's check of rules 3 and 4 against the state it installs from the baseline. Nor are `binding_epoch` and rule 15 implemented: SCP-347 makes the creator write the field, implements its rule 11 update, and implements the joiner's, the importer's, and the restorer's install. Nor are `economic_policy_hash` and rule 12 implemented: RCTX-012 adds the field to the extension type, RCTX-017 makes the running context write it, SCP-329 and SCP-330 implement its rule 11 update, RCTX-035 implements the joiner's check, and SCP-337, which adds the snapshot's `economic_policy` field, implements the importer's and the restorer's check. Nor are `governance_state_hash` and rule 13 implemented: RCTX-012 adds the field to the extension type, RCTX-017 makes the running context write it, RCTX-062 of `.docs/prds/running-context.json` builds the value, its hash and every member of it, SCP-329 and SCP-330 implement its rule 11 update, RCTX-035 implements the joiner's check, and SCP-337 the importer's and the restorer's check. Nor are `log_head_hash` and rule 14 implemented: RCTX-017 makes the running context write the field, SCP-329 and SCP-330 implement the rule 11 update of `log_head_hash` on every leaf-bearing Commit, RCTX-035 and RCTX-036 implement the joiner's check and its acceptance of leaves by inclusion, and SCP-337 the importer's and the restorer's. `governance_policy_hash` hashes the governance policy defined above (RCTX-003). The creator writes the `0xFF02` extension into the MLS `group_context` at group creation, and KeyPackages declare support for it; it is carried unmodified through the Welcome and subsequent Commits as part of the group's committed cryptographic identity. On join (Welcome processing) and on import/restore, the joiner reads the group's committed extension and verifies the caller-supplied (or snapshot) context parameters AND the presented `creator_did` against it per the validation rules above before installing any crypto state or authority — a group presenting no `0xFF02` extension (rule 1), one whose contents diverge from the consented parameters, or one whose committed genesis `creator_did` differs from the `creator_did` the joiner is asked to install as admin (rule 8), is rejected before any governance engine or admin set is built. Authority — including the identity of the creator/admin — is therefore derived from the cryptographically committed extension, never from unverified caller-supplied parameters or an unverified bundle-asserted creator.

**Parent awareness.** When Context A's governance receives a child creation proposal that includes Context B as a co-parent, A's governance sees B's context metadata (§5.7) — ceiling, member count, governance model, age, etc. This is the same metadata visible to anyone inspecting a context before joining. A's governance can evaluate whether a relationship with B is acceptable based on this metadata.

### 5.13.4 Parent Governance Configuration

The governance relationship between parents and child is configurable at creation time — not prescribed by the protocol. The creators (with parent governance approval) configure a set of parent governance permissions that define what authority each parent retains over the child after creation.

**Configurable permissions (per parent):**

```
ParentGovernanceConfig {
  can_close_child:       Bool    // Can this parent unilaterally close the child?
  can_evict_members:     Bool    // Can this parent evict members from the child?
  can_restrict_ceiling:  Bool    // Can this parent further restrict the child's ceiling?
  requires_approval_for: [       // What child operations require this parent's approval?
    | governanceChange           // Child governance model changes
    | outletRegistration           // New outlets added to child
    | ceilingChange              // Child ceiling modifications (only applicable if child has `governed` ceiling policy, §5.3)
    | membershipChange           // Members added/removed
  ]
  on_sever: .evict_unique_members  // When this parent severs: evict members eligible only through this parent
          | .cascade_close          // When this parent severs: close the child entirely
          | .preserve_membership    // When this parent severs: child continues, current members retain membership
                                    // (members lose their eligibility anchor but keep their seat — a deliberate
                                    // governance choice to prioritize continuity over strict eligibility enforcement)
}
```

A child's running context would make the `.evict_unique_members` and `.cascade_close` outcomes by a Commit its context leaf authors, which no member of the child can check without the parent's state. Until `00-open-questions.md` "Changes a parent forces on a child context" is settled, no running context makes either, and context creation rejects a parent link whose `on_sever` is other than `.preserve_membership`.

The four powers above the `on_sever` field fall under the same entry: a parent's close of the child (`can_close_child`), its eviction of members (`can_evict_members`) and its ceiling restriction (`can_restrict_ceiling`) would each be a Commit the child's context leaf authors on the parent's state, and `requires_approval_for` would make a child Commit wait on a parent's approval that no member of the child holds. Until that entry is settled, no running context exercises any of the four, and context creation rejects a parent link whose `can_close_child`, `can_evict_members` or `can_restrict_ceiling` is true, or whose `requires_approval_for` is non-empty.

**Both parents agree on EACH OTHER'S configuration at creation time.** This is mutual consent — A sees what governance authority B will have over the child, and vice versa. The configuration is visible in the child's metadata (§5.7) so members can evaluate the governance structure before joining.

**Examples of common configurations:**

**Symmetric collaboration** (two teams working together):
```
Parent A config: { can_close: false, can_evict: false, can_restrict: false,
                   requires_approval_for: [], on_sever: .evict_unique_members }
Parent B config: { same as A }
// Neither parent can unilaterally control the child. Severing removes that
// parent's unique members. The child governs itself within the ceiling.
```

**Durable joint venture** (relationship outlives either parent):
```
Parent A config: { can_close: false, can_evict: false, can_restrict: false,
                   requires_approval_for: [], on_sever: .preserve_membership }
Parent B config: { same as A }
// If either parent closes, the child continues with all current members.
// Members who were eligible only through the severed parent keep their seat.
// The child's own governance takes over fully. Use when the child's work
// should survive parent reorganization.
```

**Service relationship** (B provides a service to A's members):
```
Parent A config: { can_close: true, can_evict: false, can_restrict: false,
                   requires_approval_for: [], on_sever: .cascade_close }
Parent B config: { can_close: false, can_evict: false, can_restrict: true,
                   requires_approval_for: [outletRegistration], on_sever: .cascade_close }
// A can shut down the relationship. B controls the outlets (it's the service provider).
// If either severs, the child closes entirely.
```

**Supervised sub-space** (single-parent nesting):
```
Parent A config: { can_close: true, can_evict: true, can_restrict: true,
                   requires_approval_for: [governanceChange, ceilingChange],
                   on_sever: .cascade_close }
// Full parental authority. The child is a room within A.
```

Until that entry is settled, context creation rejects each example above that declares `.evict_unique_members` or `.cascade_close`, a power flag that is true, or a non-empty `requires_approval_for`.

**The parent governance configuration is immutable after creation.** Changing it would require creating a new child with different configuration. This prevents governance bait-and-switch — members join the child knowing exactly what authority each parent has, and that doesn't change.

### 5.13.5 Lifecycle Coupling

**Children cannot outlive all parents. No orphans, once `00-open-questions.md` "Changes a parent forces on a child context" is settled.**

- When a parent context closes (manually or via TTL expiry), the parent-child relationship severs. The `on_sever` action configured for that parent executes. A child's running context would make the `.evict_unique_members` and `.cascade_close` outcomes by a Commit its context leaf authors, which no member of the child can check without the parent's state. Until `00-open-questions.md` "Changes a parent forces on a child context" is settled, no running context makes either, and context creation rejects a parent link whose `on_sever` is other than `.preserve_membership` (§5.13.4).
- If the last parent closes, the child closes regardless of `on_sever` configuration. A child with no parents has no trust anchors and no structural governance authority. It closes. Even `.preserve_membership` cannot prevent this — the option preserves membership through individual parent severances, not through the loss of all parents. That close would be a Commit the child's context leaf authors on a parent's state, which no member of the child holds. Until `00-open-questions.md` "Changes a parent forces on a child context" is settled, a child whose last parent closes stays open, under its own governance, until its own TTL or a `CloseContext` of its own, and no Commit derives `ClosedByOrphan` or `ChildClosed` with reason `.orphaned`. TTL inheritance (below) bounds that gap: a child of a parent with a TTL closes by its own TTL no later than that parent's deadline. A child whose parents have no TTL closes only by its members' `CloseContext`.
- Children can close independently without affecting any parent. A child closing is logged in every parent's event log.

**TTL inheritance.** A child's TTL cannot exceed the minimum TTL of its parents (among parents that have TTLs). If parent A has TTL = 1 hour and parent B has no TTL, the child's TTL is bounded by 1 hour. If neither parent has a TTL, the child's TTL is unconstrained.

Rationale: TTL is part of the opt-in contract (§5.10). Parent A's members consented to a 1-hour interaction. A child that outlives A would extend the interaction's footprint beyond what A's members expected. Bounding the child's TTL by the parent's prevents this.

**Lifecycle event log entries:**

```
In parent's event log:
  ChildCreated { child_id, co_parents: [contextID], creator: Identifier, ceiling, config }
  ChildClosed  { child_id, reason: .manual | .ttl_expiry | .parent_sever | .orphaned }

In child's event log:
  Created           { parents: [contextID], ceiling, config }
  ParentSevered     { parent_id, reason: .closed | .manual_sever, action: on_sever }
  MemberEvicted     { did, reason: .parent_sever(parent_id) }
  ClosedByOrphan    { last_parent_id }
```

### 5.13.6 Metadata and Legibility

Child context metadata (§5.7) includes all standard context metadata plus:

- **Parent context IDs.** The full list of parent contexts.
- **Parent metadata summaries.** For each parent: ceiling, governance model, member count, age. Enough to evaluate the trust basis without joining the parent.
- **Parent governance configuration.** What authority each parent has over the child (§5.13.4).
- **Eligibility basis.** Which parent(s) the prospective member would join through.

This means a member evaluating whether to join a child sees: "This is a child of contexts A and B. A has 30 members, single-admin governance, ceiling [msg, outlets]. B has 15 members, multi-sig governance, ceiling [msg]. The child's ceiling is [msg]. Parent A can close the child unilaterally. Parent B cannot. If A severs, members from A only are evicted."

Full legibility before opt-in applies to nesting relationships the same as everything else in the protocol. No hidden parent governance. No undisclosed co-parents.

### 5.13.7 Interaction with Other Mechanisms

**Templates.** Well-known templates (§5.12.1) can be used for child contexts. The template constrains the child's params as usual; the parent relationship adds the ceiling intersection and lifecycle coupling on top. A child created from `bilateral-ephemeral` with two parents is an ephemeral bridge — TTL'd, keys destroyed on close, ceiling ≤ intersection.

**Standing contexts.** A standing context (§5.12.6) between Alice and Bob can be modeled as a multi-parent child of whatever context(s) Alice and Bob share. This is not required — standing contexts remain lightweight bilateral contexts that work without nesting. But if structural governance over the standing context is desired (a parent context's governance should have authority over the channel), nesting provides that.

**Outlet interfaces.** Outlet interfaces (§6.2) and multi-parent children serve different purposes and coexist:

| | Outlet interface | Multi-parent child |
|---|---|---|
| Relationship | Asymmetric (caller/outlet) | Symmetric (peers) |
| Data flow | Structured (schema-declared) | Full context (messages, outlets, everything) |
| Governance | Both contexts govern each call | Configured at creation, child self-governs |
| Duration | Per-call (or per-session) | Persistent (until closed or TTL) |
| Use case | Service calls, data queries | Collaboration, negotiation, ongoing peer interaction |

A context might use both: outlet interfaces for structured service queries and a multi-parent child for ongoing collaboration with the same counterpart.

**Provenance.** Data originating in a child context carries provenance (§7.7) that includes the child's parent lineage. When data from a child crosses another context boundary (via outlet interface or further nesting), the provenance chain includes the child and its parents. This makes the trust basis structurally legible: "this data came from a child of A and B" tells the receiver more than "this data came from some context."

**Auto-accept and child contexts.** Child-context eligibility (§5.13.2) is a cryptographically-enforced **floor** on *who can reach you* with a child invitation — a child can only be offered by a context you are already a verified member of (node-enforced, §5.13.2), not an SDK honor system. It is **not** a trust signal and does **not** trigger auto-accept. Auto-accepting a child invitation follows the same §5.12.2 rule as any other context: the inviter MUST be on the operator's `known_did` allowlist, with the ceiling/TTL caps the policy specifies; otherwise the invitation prompts the human (default-deny). Co-membership in a parent is the floor that lets the invitation reach you, never a substitute for the allowlist.

**Mixed-mode nesting.** A child context may have a different `ContextMode` than its parents. A Broadcast child of Encrypted parents enables public read access to curated content from a private group. An Encrypted child of Broadcast parents enables private discussion among subscribers. Ceiling inheritance (§5.13.1) and eligibility enforcement (§5.13.2) operate identically regardless of mode — they are structural properties, not encryption properties. The child's mode is declared at creation and visible in metadata.

### 5.13.8 Nesting Depth

Context-configurable via `ContextParams::max_nesting_depth`. Unbounded by default; contexts MAY set a limit. When set, the limit applies to the longest path from any root ancestor to the context being created. Nesting depth is immutable after context creation.

Deep nesting increases:

- Governance complexity (each level adds configurable permissions)
- Ceiling reduction (each level can only narrow, so deep nesting converges on empty ceilings)
- Lifecycle cascade depth (closing a grandparent cascades through children and grandchildren)
- Trust evaluation complexity (provenance with deep nesting lineage is harder to evaluate)

These costs are borne by context participants, not the protocol. Contexts that need deep hierarchies (organizational structures, layered communities) set `max_nesting_depth: None` (the default). Contexts wanting to bound complexity set an explicit limit (e.g., `Some(3)` for the previous behavior). See ADR-043.

## 5.14 Broadcast Contexts

Broadcast contexts (`ContextMode::Broadcast`) provide a feed/broadcast pattern for one-to-many communication at unlimited subscriber scale. Authors publish broadcast-key-encrypted content; subscribers request author keys and decrypt locally. Content is encrypted under per-author AES-256 broadcast keys, distributed by a pull-based protocol identical to the one used for sender keys in encrypted contexts (§9.16.2), and never under an MLS group key. The members holding `admin` and the authors form an MLS group, the authors group, which the context's running context founds with its context leaf (§5.16.3) and whose Commits order the governance actions only authors take; subscribers are not members of it and register outside it (§5.14.3, §5.14.13).

### 5.14.1 ContextMode

```rust
pub enum ContextMode {
    Encrypted,  // MLS-backed, sender-side keys, full forward secrecy (default)
    Broadcast,  // Per-author broadcast keys for content, an MLS group of authors only, mandatory subscriber registration
}
```

Added to `ContextParams`. Immutable after creation. Encrypted is the default for all contexts that do not explicitly specify a mode.

### 5.14.2 Author Broadcast Keys

Each author holds an AES-256-GCM broadcast key with a monotonic epoch counter. The mechanism is identical to encrypted-context sender keys (§9.16), but no broadcast key protects an MLS message. An author answers a subscriber's key request as a node message at the context's public `routing_id`, because a subscriber is not a member of the authors group, and answers another author's request as an MLS application message in the authors group (§5.14.13). Every broadcast key response starts a push chain as §9.16.9 states, with `ck_0` exported from that response's HPKE context, so the author's next `BroadcastEpochAdvance` carries the new key to every subscriber and author it keeps a chain with (§5.14.8).

**Broadcast key cohesion invariant:** An author's broadcast key is intrinsic to the broadcast context — created when the author role is granted, used exclusively within that context, and destroyed when the context closes or the author is removed. A broadcast context without its author keys is not a valid state. Implementations MUST NOT store broadcast keys separately from the broadcast context state; they are created together, used together, and destroyed together. Separating them creates orphaned keys or keyless contexts, both of which are security-relevant defects.

**Key lifecycle:**

1. Author generates initial broadcast key (epoch 0) on role grant.
2. Normal operation: encrypt content with current key.
3. On block: increment epoch, generate new key, publish a `BroadcastEpochAdvance` that pushes the new key on every chain the author keeps, none with the blocked identity (§5.14.8).
4. A subscriber that holds no chain requests the new key → author checks block list → responds with HPKE-sealed key or ignores.
5. On unblock: author can redistribute the key to the previously blocked identity on its next request.

**Key derivation:** New keys on rotation are freshly generated random 32-byte AES-256 keys (not HKDF-derived from a master secret). This provides key independence — compromise of one epoch's key reveals nothing about other epochs.

**The subscriber's `author_keys` cache, and the standing check that gates it.** A subscriber holds, per broadcast context, one entry per author it has received a key from: the author's identifier, the broadcast key, and that key's epoch. The entry is what lets a subscriber decrypt an author's content without a fresh key request on every message, and it is the cache `09-security-model.md` §9.11 names among the acts a standing withholds. **A subscriber MUST read that author's `ContinuityStanding` before it accepts a key into this cache and before it decrypts under an entry already in it**, applying §9.11's gate list and naming no standing value of its own, resolving that author's key-event log within `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` (`09-security-model.md` §9.18.7) as every other auto-accept gate does; where §9.11's list withholds the act the subscriber surfaces the author's content as unverified and takes no entry. Without that check a subscriber keeps decrypting under a key an attacker distributed while holding a stolen `#active`, for as long as that author publishes no epoch advance.

**HPKE parameters for broadcast key distribution.** Broadcast key distribution uses HPKE Base mode (RFC 9180) with the same suite as sender key distribution (§9.16.2): MLKEM1024-P384, HKDF-SHA384, AES-256-GCM. The `info` and `aad` parameters use a distinct domain separator:

```
info = "scp-broadcast-key-v1" || len(context_id) || context_id || len(author_did) || author_did || epoch_bytes
aad  = len(context_id) || context_id || len(author_did) || author_did || epoch_bytes || bound_epoch_bytes
```

Where `context_id` and `author_did` are UTF-8 bytes, each preceded by a 4-byte big-endian unsigned length prefix (`len(...)`) per the §9.5.1 encoding rules, and `epoch_bytes` is the 8-byte big-endian encoding of the broadcast key epoch (fixed-width, no length prefix needed). A broadcast key response carries `bound_epoch` as `SenderKeyResponse` does (§9.16.2): the bound epoch of the key, the `bound_epoch` of the author's `BroadcastEpochAdvance` for that epoch, or 0 for epoch 0. `bound_epoch_bytes` is its 8-byte big-endian encoding, so a key response whose `bound_epoch` was changed in transit fails to open (ADR-066 decision 39). The length prefixes prevent boundary-shift ambiguity, where a `context_id` suffix could masquerade as an `author_did` prefix — matching the sender-key (§9.16.2) and access-key (§9.17.1) `info`/`aad` constructions. The `"scp-broadcast-key-v1"` domain separator is distinct from `"scp-sender-key-v1"` (encrypted contexts) and `"scp-access-key-v1"` (content access keys), preventing cross-protocol key confusion. The three domain separators ensure that an HPKE ciphertext produced in one protocol cannot be replayed in another — different `info` values produce different HPKE key schedules.

### 5.14.3 Subscriber Registration

Broadcast contexts reuse the two-tier membership model from contexts with discovery outlets (§6.2.2B [no such section]):

- **Writer tier (authors):** Hold `messages:write` UCAN. Members of the authors group (§5.14.13), so the group's member limits bound them. Manage content and key distribution.
- **Reader tier (subscribers):** identity-authenticated (open) or UCAN-authenticated (gated). Unbounded, because they are not members of the authors group. Receive author broadcast keys by push and on request.

Subscribers register via identity-signed requests — the same pattern context readers use:

```rust
pub struct SubscriberRegistration {
    pub subscriber_did: Identifier,
    pub wrapping_pubkey: HpkePublicKey,
    pub ucan: Option<UcanToken>,   // Required for gated contexts (messages:read UCAN)
    pub timestamp: u64,
    pub signature: ScpSignature,
}
```

- Published to the context's `routing_id` as a structured node message.
- Author SDKs process registrations, respond with current broadcast key via the pull-based key protocol.
- Each author records the registration in its own subscriber registry. No event-log leaf records it and no authors-group Commit carries it, because every leaf of the commit-ordered log is one that an authors-group Commit derives (§5.14.10), and registration is not a governance action (ADR-066 decision 38 amendment). Whether this registration admits a subscriber to a running context's subscriber-mode link (§5.16.7, "Context link"), which party admits one, and how a running context learns of it, are open (`00-open-questions.md`, "Who admits a broadcast subscriber").

### 5.14.4 Open vs. Gated Broadcast

The distinction between open and gated broadcast is expressed through the existing role/UCAN system at the template level, not through a new enum:

**Open broadcast** (`public-broadcast` template): An author grants a subscriber `messages:read` on identity-authenticated registration — no admin-issued UCAN required. A subscriber holds no role (§5.6.1). This mirrors context readers who query via identity-signed requests without UCAN.

**Gated broadcast** (`gated-broadcast` template): A subscriber's read right requires an explicit `messages:read` UCAN from the context admin. Same as encrypted context membership — capabilities require admin-issued tokens.

**Key request validation:**
- Open: author checks block list only. Not blocked → respond with key.
- Gated: author checks (1) the `messages:read` UCAN it verified at the subscriber's admission (`07-trust-validation-and-capabilities.md` §7.2.1, "Broadcast admission"), with the check this section states for a push, and (2) block list. Both pass → respond with key.

In a gated context an author runs the UCAN check again before each push (§9.16.9). It pushes a key on a chain with a gated subscriber only while the UCAN it last verified for that subscriber verifies with every proof in its delegation chain, no proof's CID is in the authors group's `ucan_revocations` (`07-trust-validation-and-capabilities.md` §7.3.1.1), and the UCAN's `exp` has not passed by the author's clock. When the check fails, the author drops its chains with the subscriber, so the subscriber's next key arrives only through a key request, which the same check denies. A revoked or expired `messages:read` UCAN therefore cuts off key delivery through each author's own check, and no author keeps a set of subscribers shared with the others. The architect agent designed this check (ADR-066 decision 39).

Gated contexts enable: paid subscriptions (admin grants `messages:read` after payment verification — see §19.10 `paid-broadcast` template), invite-only communities (admin grants `messages:read` to approved members), and tiered access (scoped UCANs for different content levels).

The open/gated distinction governs all access paths to context content, not just key distribution. This includes HTTP broadcast projection (§18.11) — gated contexts require UCAN authentication on projection endpoints; open contexts serve publicly. The `ProjectionPolicy` on `ContextParams` provides per-author granularity within the bounds set by the admission mode. See §18.11.2.1 for the full projection policy specification.

### 5.14.5 BroadcastEnvelope

```rust
pub struct BroadcastEnvelope {
    pub version: u16,                   // Protocol version (§13.2.2). SCP/1.0 = 0x0100
    pub context_id: ContextId,
    pub author_did: Identifier,
    pub sequence: u64,
    pub key_epoch: u64,
    pub timestamp: u64,
    pub nonce: [u8; 12],                // AES-256-GCM nonce (random 12 bytes per message)
    pub encrypted_content: Vec<u8>,     // AES-256-GCM ciphertext || auth_tag
    pub provenance: Option<DataProvenance>,
    pub signature: ScpSignature,
}
```

**No `content_hash` field.** The envelope carries no hash of the plaintext: a cleartext plaintext hash would create a confirmation oracle for low-entropy messages (ADR-038). The signature binds `SHA-256(encrypted_content)`, a hash of the already-public ciphertext that a receiver recomputes from the envelope, so it reveals nothing the ciphertext does not and a receiver still verifies the signature before decryption, without touching key material.

**Nonce generation.** The `nonce` field is a random 12-byte value generated via `OsRng` (CSPRNG) per message. Each invocation of `seal_broadcast` generates a fresh nonce. The nonce is a top-level field (not embedded in `content`) so that it participates in the signature and is authenticated independently of AEAD verification. Random nonces are safe because: (1) each broadcast key encrypts at most 2^32 messages before rotation (key epoch advance on block events), well below the 2^48 birthday bound for AES-256-GCM with 96-bit random nonces; (2) no state synchronization is required between sender and receiver; (3) the construction matches the sender key layer (§9.16.1) and the WrappedContent nonce (§9.17.3).

**AES-256-GCM additional authenticated data (AAD).** Content encryption in broadcast envelopes MUST bind the cleartext metadata fields as AAD:

```
aad = context_id || author_did || key_epoch_bytes || sequence_bytes
```

Where `context_id` and `author_did` are UTF-8 bytes (4-byte BE length prefix + bytes), `key_epoch_bytes` is 8-byte big-endian, and `sequence_bytes` is 8-byte big-endian. This prevents attribution forgery, epoch substitution, and message reordering by context members who possess the broadcast key. Tampering with any cleartext metadata field causes AEAD tag verification to fail on decryption.

**Signature formula:**
```
composite_sign(active_signing_key, SHA-256(
    "SCP-BROADCAST-ENVELOPE-V1:" || version || len(context_id) || context_id || len(author_did) || author_did || len(signing_key_id) || signing_key_id || sequence || key_epoch || timestamp || nonce || content_hash || provenance_hash
))
```

Where:
- `signing_key_id` is the verification-method fragment the author signed under, `#active` (`09-security-model.md` §9.5.2). It is in the preimage only and never on the wire: a cleartext key reference would tell every node which persona signed each post. Under ADR-063 an identity has no agent key, so a verifier recomputes the preimage with `#active` alone.
- `content_hash = SHA-256(encrypted_content)`, the hash of the envelope's `ciphertext || auth_tag` exactly as it is carried, 32 bytes raw.
- `provenance_hash = SHA-256(serialize(provenance))` if present, or `SHA-256(0x00)` if absent (same sentinel as InnerEnvelope, ADR-002). `serialize` is the canonical provenance encoding defined in §24.3.3: positional MessagePack (`rmp_serde::to_vec`) over the `DataProvenance` struct in declaration field order. This is the same encoding used for the event-log provenance-hash leaves, so the value is identical whether computed on the signed broadcast path or the event-log path.
- Variable-length fields (`context_id`, `author_did`) are 4-byte big-endian length-prefixed.
- `version` is 2 bytes big-endian.
- `sequence`, `key_epoch`, `timestamp` are 8 bytes big-endian.
- `nonce` is 12 bytes raw (fixed-size, no length prefix).
- `provenance_hash` is 32 bytes raw.

The domain separator `"SCP-BROADCAST-ENVELOPE-V1:"` prevents cross-protocol payload confusion. `content_hash` is what binds the signature to the content. The broadcast key is symmetric and every subscriber of an open context holds it (§5.14.4), so a key holder can keep every other signed field byte-identical, nonce included, encrypt chosen plaintext under the same key, nonce and AAD, and compute a valid tag; only a hash of the ciphertext in the preimage makes that envelope fail the author's signature.

**Send path:** validate UCAN (`messages:write`) → assign sequence number → generate random 12-byte nonce → AES-256-GCM encrypt plaintext with author broadcast key using nonce and AAD → hash provenance and the ciphertext → sign (the domain-separated hash of version, context_id, author_did, signing_key_id, sequence, key_epoch, timestamp, nonce, content_hash, provenance_hash) → serialize BroadcastEnvelope (cleartext metadata + encrypted payload) → submit it inside an authors-group application message of kind 0x02 to the running context (§5.16.5), which appends it and serves it to every subscriber's context link (§5.16.7).

**Post storage.** A running context stores each envelope it appends, sealed under its storage key (§5.16.2 item 8), and a subscriber reads earlier envelopes through CatchUp frames on its context link (§5.16.7).

**Receive path:** Entry frame on the subscriber's context link → verify the entry's record signatures (§5.16.5, "Acceptance") → deserialize → verify the signature (pre-decryption rejection of forgeries) under the author's `#active` key the author's key state lists `Current`, or under a retired author key by the broadcast boundary rule of `09-security-model.md` §9.7.1 "The boundary in a broadcast context": below the step `key_epoch` and at or below the `last_sequence` the author's `BroadcastEpochAdvance` (§5.14.8) records, and `Invalid{NoBoundary}` with no such distribution → decrypt with cached author broadcast key for this epoch using envelope nonce and reconstructed AAD → verify author UCAN → replay check (sequence number) → deliver to application layer.

**No plaintext hash in envelope or signature.** The BroadcastEnvelope does not contain a `content_hash` field, and the signature's `content_hash` is the hash of the ciphertext, never of the plaintext. A plaintext hash placed alongside ciphertext would create a confirmation oracle for low-entropy messages (ADR-038). Because every signed field, `content_hash` included, is computed from cleartext envelope bytes, receivers keep **pre-decryption signature verification**: they reject forged envelopes without accessing the broadcast key. The cleartext BroadcastEnvelope contains only: `version`, `context_id`, `author_did`, `sequence`, `key_epoch`, `timestamp`, `nonce`, `encrypted_content`, `provenance`, and `signature`.

### 5.14.6 Routing

`routing_id = SHA-256(context_id)` — publicly derivable. It carries registrations, key requests and responses, and `BroadcastEpochAdvance`s (§5.14.13); a subscriber receives envelopes over its context link (§5.16.7), and cannot read content without author broadcast keys. This differs from encrypted context routing where `routing_id` is derived via HKDF from identity key material (§9.10.4) — broadcast contexts use a public derivation because author identity is visible in the BroadcastEnvelope (not hidden inside MLS encryption).

### 5.14.7 Membership

| Participant | UCAN | Registered | Write | Read |
|---|---|---|---|---|
| Admin (role `admin`; the creator at creation) | Yes (full) | Yes | Yes | Yes |
| Author (role `author`) | Yes (`messages:write`) | Yes | Yes | Yes |
| Subscriber (open) | No (identity-auth only) | Yes (identifier + wrapping key) | No | Yes |
| Subscriber (gated) | Yes (`messages:read`) | Yes (identifier + wrapping key + UCAN) | No | Yes |

The admin and the authors are members of the authors group (§5.14.13); subscribers are not, and a subscriber holds no role (§5.6.1).

### 5.14.8 Blocking

Author-level, cryptographic, pull-based — the same protocol as encrypted contexts (§9.16.3):

1. Author adds the identity to its block list, drops its push chains with that identity, and increments key epoch.
2. Publishes a `BroadcastEpochAdvance` at the public `routing_id`, with a pushed entry for every push chain it keeps (§9.16.9), before any envelope under the new key.
3. The blocked subscriber holds no entry, and its key request gets no response → cannot decrypt future content.
4. Every other subscriber installs the new key from its pushed entry and continues reading; one that holds no chain requests the key and gets it HPKE-encrypted.

Blocking is per-author. Author A blocking a subscriber does not affect the subscriber's access to Author B's content.

**`BroadcastEpochAdvance`.** `BroadcastEpochAdvance { context_id, author_did, epoch, bound_epoch, last_sequence, drop_event, pushed, signature }` announces an author's new broadcast key; the architect agent designed it under ADR-066 decision 38. `epoch` is the new key epoch. `bound_epoch` is the authors group's context epoch (§5.13.3) in which the author rotated, at least the epoch F that a binding governance Commit created when one caused the rotation (§5.14.13). `last_sequence` is the author's highest chunk sequence under the previous key, the value `09-security-model.md` §9.7.1 reads as the boundary for a retired author key. `drop_event` is the §9.5.1 preimage digest of the author's key event that dropped its retired `#active` key, or absent on an advance that records no identity-key rotation, such as a block's or a `RotateContentKeys` rotation's. **The advance at the rotation.** When the author's key-event log drops its `#active` key K, the author increments its key epoch and publishes an advance whose `drop_event` names the event that dropped K, signed under the key that event installs; that advance is the one at K's rotation, and no other advance names that event. An advance verifies in the attestation class, under the author's current `#active` key, so the advance at K's rotation stops verifying once a later rotation drops the key that signed it. At each rotation the author therefore re-signs, under the key the rotation installs, the advance at every earlier retired key's rotation, with the six fields its signature covers unchanged, and publishes each again, so a subscriber that arrives after several rotations still obtains every step; a retired key whose advance the subscriber cannot obtain leaves its chunks `Invalid{NoBoundary}` (`09-security-model.md` §9.7.1). A re-published advance carries an empty `pushed`, because the key it announced is no longer the author's current key. A subscriber records a re-published advance only as a §9.7.1 boundary step for the retired key its `drop_event` names, and never moves its key epoch backward: an advance whose `epoch` lies below the key epoch the subscriber holds for that author installs no key. `pushed` holds one `PushedSenderKey` per push chain the author keeps, built as §9.16.9 states with `author_did` in place of `sender_did` in the `aad`. The signature is the author's `#active` composite signature over SHA-256(`"SCP-BROADCAST-EPOCH-ADVANCE-V1:"` ‖ BE32(len(context_id)) ‖ context_id ‖ BE32(len(author_did)) ‖ author_did ‖ BE64(epoch) ‖ BE64(bound_epoch) ‖ BE64(last_sequence) ‖ drop_event), where `drop_event` is 32 bytes with no prefix and an absent one is the 32 bytes `SHA-256(0x00)` bare (`09-security-model.md` §9.5.1), in the attestation class of §9.7.1. It covers no pushed entry, because each entry's AEAD tag authenticates it to the other end of its chain. The advance travels at the public `routing_id` and is exempt from the 64 KiB management payload cap, as §9.16.9 exempts the sender-key advance.

**Governance-level subscriber ban.** When the context's capability ceiling includes `member:ban` (§5.3), governance can execute `RevokeAccess { did, access: Read }` (§5.9, ADR-031) against broadcast subscribers. Unlike per-author blocking (which is unilateral and affects only one author's content), a governance ban executes as an authors-group Commit (§5.14.13): its `GovernanceActionExecuted` leaf adds the subscriber to `read_bans`, and every author then removes the subscriber from its registry, adds it to its block list, and rotates its broadcast key. This mirrors `RevokeAccess` semantics in encrypted contexts (MLS group removal), adapted for broadcast's per-author key model. The ban acts among the authors only: no record of it travels at the public `routing_id`, and no subscriber needs to know who is banned.

Governance ban lifecycle:

1. Governance proposal: `RevokeAccess { did, access: Read }` — proposed via the standard governance flow (§5.9) in the authors group.
2. Every receiver of the executing Commit verifies `member:ban` in the ceiling and rejects the Commit when it is absent (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 2).
3. The executing Commit creates authors-group epoch F. Its `GovernanceActionExecuted` leaf adds the subscriber to `read_bans` in the one durable step of `07-trust-validation-and-capabilities.md` §7.3.1.1 step 3. The member surfaces a local `ReadAccessRevoked` `ContextEvent`.
4. On merging the Commit, every author removes the subscriber from its registry, adds it to its block list, drops its push chains with it, rotates its broadcast key, and publishes a `BroadcastEpochAdvance` with `bound_epoch` at least F before it publishes any envelope under the new key (ADR-066 decisions 36 and 38). An author that was offline rotates before its first envelope after it catches up.
5. Future key requests from the banned subscriber return `Deny` for all authors, because every author reads `read_bans` from its governance state.

`RestoreAccess { did, capabilities }` reverses the ban as an authors-group Commit whose `GovernanceActionExecuted` leaf removes the subscriber from `read_bans`, and every author removes it from its block list. The subscriber is NOT re-registered (they must re-register manually). No key rotation on restore (forward-only — unban grants future access, the registration gap is permanent). The member surfaces a local `ReadAccessRestored` `ContextEvent`.

A governance ban is recorded in `read_bans`, which the authors group's Commits set (`07-trust-validation-and-capabilities.md` §7.3.1.1), independent of each author's subscriber registry and of `read_exclusion_list`; it persists across the banned subject's own leave and across a subsequent `RemoveMember`, and is cleared ONLY by an authority via `RestoreAccess`. An author refuses a registration from an identity `read_bans` holds. Consequently a banned identity cannot re-subscribe by leaving and replaying a retained `messages:read` UCAN.

Default template configuration: encrypted templates include `member:ban` in their ceiling by default (§5.12.1); broadcast templates do not. Broadcast contexts can add `member:ban` via explicit `ContextParams` at creation or via `ModifyCeiling` governance action if `CeilingPolicy::Governed`.

**Author removal.** Removing an author from a broadcast context (revoking their broadcast key and preventing future publishing) is a governance-gated action. Author removal uses `GovernanceAction::RevokeAccess { did, access: Write }` — the general content access revocation mechanism (§5.9, ADR-031). `RevokeAccess` with `access: Both` stops publishing AND suppresses historical content; `access: Write` stops future publishing only. There is no standalone API to remove an author without governance approval. This enforces the protocol tenet: "Agents are participants, not enforcers." When the governance proposal is approved and executed, its authors-group Commit removes the author's leaf and derives `MemberLeft [did, the role before the Commit]` before its `GovernanceActionExecuted` leaf (§5.14.13); the author's broadcast key is destroyed, `publish()` returns `PermissionDenied`, key requests for the author return `Deny`, and the member surfaces a local `WriteAccessRevoked` `ContextEvent`. Subscribers who cached the author's old key can still decrypt historical messages (unless `access: Both` was used, in which case access keys are also destroyed per §9.17).

**`RotateContentKeys` broadcast key rotation.** When the `RotateContentKeys` governance action executes on a broadcast context, as an authors-group Commit that creates epoch F, every author MUST advance its broadcast key epoch and publish a `BroadcastEpochAdvance` with `bound_epoch` at least F before any envelope under the new key, as step 4 of the ban lifecycle states. This is the governance-triggered key hygiene path: it changes neither `read_bans`, any author's subscriber registry, nor any block list, but advances every author's epoch to forward-fence observers who hold cached broadcast keys. The Commit's `GovernanceActionExecuted` leaf records the rotation, and the member surfaces a local `ContentKeysRotated` `ContextEvent`.

**Sybil resistance.** Broadcast contexts are the primary target for Sybil block bypass because subscriber key requests travel as node messages at the public `routing_id` (subscribers are not members of the authors group). The membership gate in `handle_sender_key_request` verifies that the requester is a registered subscriber before distributing keys. Identity-linked block expansion and group blocking further mitigate Sybil attacks. See §9.16.6 for the full mitigation specification.

**Durability (crash boundary).** A per-author block AND a governance ban are **authorization-downward** operations (§9.4.2): each advances the per-author broadcast key epoch and/or adds an identity to a block list, revoking future key access. They MUST be **sync-persisted fail-closed** — the block/ban is durable, atomically with the context's `read_exclusion_list`, BEFORE the operation is acknowledged and before any observer (the acking caller, the `BroadcastEpochAdvance`, the local `MemberBlocked` or `ReadAccessRevoked` `ContextEvent`) sees the effect. A crash in the write-coalescing window MUST NOT roll a completed block/ban back: rolling back a block re-grants a revoked subscriber post-block key access (a confidentiality break — encryption-as-access-control, §9.5). The serve side is defense-in-depth: `handle_key_request` MUST deny any requester present in `read_exclusion_list` with the uniform deny reason (block-status non-leakage above) before evaluating per-author block state, and a context restored from persistence MUST reconcile `read_exclusion_list` back into every author's block list and drop excluded identities from the registry. Because a per-author UNILATERAL block does NOT write `read_exclusion_list`, restore-reconciliation cannot rescue that arm — the per-author block's own fail-closed persist is load-bearing. The UNBLOCK / `RestoreAccess` direction (block-list REMOVE) is authorization-UPWARD and MAY be coalesced (best-effort): a coalesce-window rollback re-instates the block, the fail-safe direction. **Voluntary unsubscribe** with forward-secrecy key rotation is authorization-UPWARD-safe in the same way and is likewise coalesced (best-effort): it only advances the per-author key epoch forward — a coalesce-window rollback returns to "subscriber present under the old key", never a re-grant — so, like UNBLOCK, it is intentionally NOT part of the fail-closed revocation path and MUST NOT be mistaken for one. **Threat-model scope.** This crash-durability guarantee is only as strong as the confidentiality and integrity of the persisted `ContextSnapshot` at rest: it defends against a crash in the write-coalescing window, NOT against an attacker who surgically tampers with the persisted bytes — storage-at-rest confidentiality/integrity is a separate boundary (the encrypted-at-rest storage layer, §17) and out of scope for this clause. See §9.4.2 and ADR-049 §9 for the persistence-tier invariant.

**Event-log leaf append failure.** No leaf this section names follows a durable state transition. A governance ban, a restore, an author removal, and a rotation each ride an authors-group Commit, whose leaves the member appends in the one durable step of `07-trust-validation-and-capabilities.md` §7.3.1.1 step 3, together with its MLS epoch and its governance state, so no leaf append can fail apart from the transition it records. A per-author block and a subscriber registration append no leaf (ADR-066 decision 38).

### 5.14.9 Capabilities

No new capability variants. `messages:write` and `messages:read` apply to both Encrypted and Broadcast modes — the abstract capability to write/read in a context. `ContextMode` determines the processing pipeline.

### 5.14.9.1 Economic Policy in Broadcast Contexts

`EconomicPolicy` (§19.3) applies to broadcast contexts identically to encrypted contexts — it is a property of `ContextParams`, not of `ContextMode`. Authors pay per-message costs; subscribers pay access costs if the context uses a gated template. `SenderVelocity` (§19.7) anti-spam metrics apply per-author in broadcast mode (each author is an independent sender). The `paid-broadcast` template (§19.8) is the canonical example of economic policy applied to broadcast contexts.

### 5.14.10 Event Log

The context's commit-ordered event log is the authors group's (§5.14.13), and every leaf in it is one that `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6 derives. Broadcast reuses existing event types:

- `MemberJoined` — an author's join, with the author's role
- `MemberLeft` — an author's removal or departure
- `GovernanceActionExecuted` — every governance action, among them `RevokeAccess` (a ban, an author removal), `RestoreAccess`, and `RotateContentKeys`
- `TokenRevoked` — reused for gated subscriber revocation, and for the revocation of any other UCAN

A subscriber's registration and departure are not log records: each author keeps its own subscriber registry (§5.14.3). `WriteAccessRevoked`, `ReadAccessRevoked`, `ReadAccessRestored`, and `ContentKeysRotated` are local `ContextEvent`s that a member surfaces when it applies the `GovernanceActionExecuted` leaf, never leaves. Content is no event-log leaf: a running context appends each `BroadcastEnvelope` to its chain as an application message (§5.16.2 item 2), and no Commit orders it. No key epoch advance is a log record (ADR-066 decisions 36 and 37): a rotation that a governance Commit causes is recorded by that Commit's `GovernanceActionExecuted` leaf, and a block's rotation is the `BroadcastEpochAdvance` application message (§5.14.8), outside the log and the snapshot. The `KeyEpochAdvance` event type is removed and its tag 18 retired.

### 5.14.11 Discovery

Broadcast contexts are discoverable through four mechanisms:

1. **Service-record entry.** Authors MAY publish an `SCPBroadcastContext` entry in their service record with the context ID and node URLs (`03-identity.md` §3.10.13).
2. **Contexts with discovery outlets.** Authors register broadcast contexts via `agent_register` in contexts with discovery outlets (§6.2.2B [no such section]), with metadata indicating the context mode.
3. **`.well-known/scp`.** Operators MAY list broadcast contexts in their `.well-known/scp` document (§18.3). Only broadcast context IDs may be listed — encrypted context IDs MUST NOT appear (§9.10 metadata privacy).
4. **Out-of-band URI.** The universal context URI format (§18.4) is used for sharing context references: `scp://context/<context_id_hex>?relay=<url>&mode=broadcast`. The legacy format `scp://broadcast/<context_id_hex>?relay=<url>` is accepted as an alias and normalized to the universal format.

### 5.14.12 Security Model Delta

Relative to Encrypted contexts, Broadcast contexts have the following security property changes:

**Retained:** composite-signature authentication, content integrity (content_hash + signature), provenance, non-repudiation, UCAN authorization, event log, human accountability.

**Changed:** Confidentiality of content via per-author broadcast key (not MLS); governance rides the authors group's MLS Commits (§5.14.13). No MLS `membership_tag` on content (authentication is signature-only). No MLS forward secrecy (mitigated by key epoch rotation on block events). Public `routing_id` (SHA-256 of context_id, not HKDF-derived). Author identity visible to every subscriber in the envelope (authors are public figures in a broadcast context — this is a feature, not a leak).

**Residual: subscribers are visible.** An observer of the public `routing_id`, a node included, learns each subscriber's identifier and when it registers and asks for keys: a registration is a signed cleartext node message that names the subscriber (§5.14.3), a key request names its requester, and each pushed entry's `chain_id` links an advance to the request that started its chain (§9.16.9).

See §9.5, §9.8, §9.9, and §9.10 for the full broadcast security analysis.

**Broadcast scale-out is a transport-layer concern.** Fan-out to large audiences is achieved by nodes/CDNs re-serving the already-public encrypted `BroadcastEnvelope` (§5.14.5) — no key delivery, grant, or saga is involved. There is no context-level "hosting" relationship: content cannot flow *through* an intermediate context to that context's members without a decrypt-then-re-encrypt stage, which violates context-isolation and encryption-as-access-control (§5.11A.6). A node re-serving ciphertext grants no new access; only an entity that independently joins B as a §5.14.3 subscriber can read B's content.

### 5.14.13 Authors Group

Alec ruled on 2026-10-21: "Yes author mls" (ADR-066 decision 38). The same day he narrowed the ruling to the governance only authors take, and confirmed that everything else about broadcast stays as it was (ADR-066 decision 38 amendment). Every detail of this subsection, and every change §5.14.2, §5.14.4, §5.14.7, §5.14.8, and §5.14.10 make under that ruling, is the architect agent's design.

**The group.** The members holding `admin` and every author of a broadcast context form one MLS group, the authors group. The creator holds `admin` at creation (§5.16.6, check 3). Its running context founds it at context creation with its context leaf (§5.16.3), as it founds an encrypted context's group, and its `0xFF02` extension carries `context_mode` 1. `07-trust-validation-and-capabilities.md` §7.3.1.1 governs every Commit of the authors group as it governs an encrypted context's: the governance leaf block, the leaf derivation, the log head, and checkpoints. The context's governance state and commit-ordered event log are the authors group's. Its Commits carry the governance leaves of the actions only authors take: an author's grant and removal, a governance ban (`RevokeAccess { did, access: Read }`) and its `RestoreAccess`, a `RotateContentKeys`, a revocation Commit's `TokenRevoked`, and an outlet change (§5.4). Subscribers are not members: they hold no leaf, the group's member limits do not count them, they register outside the group (§5.14.3), and they read content through per-author broadcast keys (§5.14.2). Any author may submit a Commit (§5.16.5), under the authorization of §7.3.1.1 step 2. Authors request each other's broadcast keys as MLS application messages in the group.

**Routing.** The authors group's Commits and application messages travel as submissions and chain entries over context links (§5.16.7), never at the public `routing_id` of §5.14.6, so a node that watches the public topic cannot tell when the authors commit. Registration records, subscriber key requests and their responses, `BroadcastEpochAdvance`s, and `BroadcastEnvelope`s travel at the public `routing_id`.

**Authors join and leave by governance.** In a broadcast context, an `AddMember` names a role that holds `messages:write`. A `ChangeRole` of an author to a role without `messages:write`, and a `RevokeAccess { did, access: Write }` or `RevokeAccess { did, access: Both }` of an author, carry one Remove of that author's leaf and derive `MemberLeft [did, the role before the Commit]` before the `GovernanceActionExecuted` leaf. `RemoveMember` is unchanged. A `RevokeAccess { did, access: Read }` names no member of the authors group.

**Bans, restores, and rotations.** A governance ban, a restore, and a `RotateContentKeys` each execute as an authors-group Commit that derives the action's `GovernanceActionExecuted` leaf (§5.14.8), so every author applies them in one order. The binding Commits of an authors group are those `09-security-model.md` §9.16.10 names: the Commit of a ban, of a `RevokeAccess { did, access: Both }`, and of a `RotateContentKeys`. On merging a binding Commit, which creates epoch F, every author that keeps read access drops its chains with the identity the Commit revoked, rotates, and publishes its `BroadcastEpochAdvance` with `bound_epoch` at least F before any envelope under the new key, and the Commit of a ban also adds the subscriber to every author's block list. A per-author block uses the same advance and rides no Commit.

**Envelopes after a binding Commit.** Before it seals an envelope, an author catches up on its chain over its context link and merges every Commit its verified chain carries (§5.16.7), and it seals only under a key whose bound epoch is at least the latest binding epoch it merged; an author that was offline therefore rotates before its first envelope after a ban it missed. No subscriber checks an envelope against a binding epoch, because no subscriber learns of a ban. No reader rule takes a key back from the identity that holds it: a banned subscriber still decrypts an envelope that an author seals under its old key, so the author's catch-up is the rule that keeps content from it, and an author that cannot reach its running context discloses what it seals until it catches up (ADR-066 decision 39).

**Subscribers verify authors as before.** A subscriber verifies each envelope by its signature and the author's `messages:write` UCAN, as the receive path of §5.14.5 states. It reads none of the authors group's state.

## 5.15 Runtime Concurrency Model

A running context serializes all mutation of its context's state through exactly one owning computation (§5.16.2). Implementations MAY use any concurrency primitive that delivers the properties below; the reference implementation uses one actor task per context. Protocol observers may depend on these properties.

### 5.15.1 Single-Context Serialization

For any given context, operations execute in a total order. No two operations on the same context observe or mutate state concurrently. The total order is determined by the arrival order of operations at the context's owning computation.

A running context's owning computation is its context's one order: it orders every Commit and application message its members submit (§5.16.2 items 1 and 2), and Alec ruled on 2026-10-25 that the environment a context runs in is a node, which does not run on phones. A member client serializes its own operations on its member state, and it merges a Commit, its own included, only at the chain position whose entry it verified (§5.16.7, "What it never finalizes").

Operations on different contexts are independent and MAY run in parallel, bounded only by the runtime's scheduling model.

Runtimes apply backpressure when a single context's operation queue grows unbounded. Implementations MUST provide a per-context queue with a finite bound of at least 256 operations; a deeper bound is permitted. Callers observe backpressure as a typed **context-busy** error (surfaced consistently across bindings; see each SDK's error taxonomy) and SHOULD retry with backoff.

Authorization-downward operations (see §9.4.2) MUST NOT be starved by coalesced or lower-priority traffic: either the queue is strict FIFO (so §9.4.2 sync-persist bounds remain time-bounded), or authorization-downward commands are processed at or above all other categories. Implementations choose; callers observe no weaker ordering than strict FIFO.

Among commands in the same priority class (including two authorization-downward operations on the same context, or an authorization-downward operation co-pending with a saga-phase message), arrival order is preserved. No reordering is permitted beyond the FIFO or strict-priority-lane-plus-FIFO shapes above; a conformant implementation never processes a later-arriving command of the same class before an earlier-arriving one of the same class.

### 5.15.2 Context State Variants

A context's state is mode-specific. An encrypted context carries MLS group state and sender keys; a broadcast context carries per-author broadcast keys, subscriber list, and author blocks.

**Mode invariant** (normative): mode is fixed at context creation; a context never changes mode over its lifetime. A mutation that would require changing mode MUST fail with a typed mode-mismatch error. This invariant is protocol-level, not concurrency-level; it is restated here because the actor-per-context model relies on it (one actor, one mode-specific state shape).

### 5.15.3 Caller-Visible Persistence Guarantee

**Observers** (used throughout §5.15, §9.4.2, §17.15): for the purposes of persistence-ordering guarantees, any of the following counts as an observer of a mutation and MUST NOT see the effect before the persist tier's guarantee completes — the caller's acknowledgment, an outgoing network message derived from the mutation, a readable event log entry, an event-log subscriber notification, a sync-tier replication stream, or a saga phase message sent to another actor. Additional observer channels a specific implementation introduces (e.g., a custom RPC stream) MUST be treated equivalently.

Operations fall into two persistence tiers.

**Sync-persisted** — the caller's acknowledgment implies durable commit. A process crash immediately after the ack does not roll back the operation, and no observer (as defined above) sees the effect before the persist completes. Sync-persisted operations — this is the complete enumeration; §9.4.2 lists the subset that is a security invariant:

- MLS epoch advance, sender-key rotation, MLS member removal
- A sender-key distribution queued for publish, in the same durable step as the rotation or Add that queued it, kept until its running context returns a receipt for it, the republish rule drops it, a newer distribution to the same target and recipient key replaces it, or its target leaves (`09-security-model.md` §9.16.9 "A distribution whose publish fails"); the drop on departure rides the durable step of the removal
- Every authorization-downward operation enumerated in §9.4.2
- Event log append (chain integrity)
- Saga phase transitions and per-actor saga-state transitions (§5.15.4)
- KeyPackage consumption (Welcome idempotency)

**Coalesced-persisted** — state MAY be persisted up to 50 ms after mutation. A process crash within this window rolls state back to the last persisted snapshot. Implementations MAY persist more aggressively but MUST NOT coalesce beyond 50 ms. The bound is observable via crash-recovery conformance tests: after sustained mutation at any rate, at most 50 ms of mutation may be absent from the post-recovery snapshot.

Coalesced rollback applies to: participation counters, velocity trackers, incremental cache updates, in-flight send-sequence assignments, and the first-attempt time and attempt count of a queued sender-key distribution. Send-sequence monotonicity is preserved across rollback by the reservation protocol in §5.15.7.

The security invariant governing which operations belong in the sync-persisted tier is stated in §9.4.2.

### 5.15.4 Cross-Context Operations Use Sagas

Operations spanning **2+ distinct** contexts — currently just cross-context outlet invocation (§6.2.4) — execute as sagas whose two sides run in their own contexts' running contexts. A's running context opens a peer link to B's running context, and the two exchange the saga's phase records in SagaPhase frames; each running context appends each phase record to its own chain before it sends it and journals each phase durably before it acts on the next (`06-cross-context-communication.md` §6.2.4, "Transport leg"). B takes `caller_context_id` from the operators whose record signatures authenticated that peer link, and `caller_did` from A's Prepare phase record (§6.2.4, "Caller authentication"). How a member learns a saga's terminal state is open (`00-open-questions.md`, "How a member learns a saga's terminal state"). (Standing-pair creation, §5.15.8, is **not** a saga: a standing pair is one context with two members and one running context, so it has no cross-context atomicity to coordinate.) Phase states and the predicates that select among their outgoing transitions:

```
Initiated --[A begins Prepare]--> PreparingA
PreparingA --[A returns Prepared]--> PreparingB
PreparingA --[A returns Rejected | Prepare timeout]--> Aborting
PreparingB --[B returns Prepared]--> Committing
PreparingB --[B returns Rejected | Prepare timeout]--> Aborting
Committing --[B returns Committed and A applies Commit-A]--> Committed (terminal)
Committing --[retry budget exhausted]--> NeedsRepair (terminal)
Aborting --[its side appends and sends an Abort phase record, or receives one]--> Aborted (terminal)
```

Each phase transition is synchronously persisted to a durable journal (§17.16) before any outbound effect of that phase — including the phase record sent to the other side — is visible. Journal durability is the gate; the subsequent phase message and any other observer channel (§5.15.3) follow after the journal's durable acknowledgment. How each running context recovers its side of a saga after a restart, when the other side runs in another node, is open (`00-open-questions.md`, "Saga crash recovery across running contexts"). §17.16.4's restore-then-replay pass assumes every participant resident in one process.

Concurrent sagas are serialized at the granularity of their **participant context set**, not supervisor-wide. A saga reserves the set of contexts it spans (each participating context's running context reserves its own `saga_pending` slot when it Prepares, and answers a Prepare with saga-busy while it holds one); a second saga whose participant set is disjoint proceeds concurrently, while a second saga whose participant set **overlaps** — shares **at least one** context with — an in-flight saga is rejected with a typed **saga-busy** error (the contended context's slot is already held; surfaced consistently across bindings). Overlap is non-empty participant-set intersection: sharing a single context is sufficient to conflict, so two sagas that share only one common context (e.g. two cross-context outlet invocations that share a common target context) serialize at that shared context and never run concurrently. A `NeedsRepair` outcome **releases** the concurrency reservation: an operator action still resolves the divergence, but a stuck saga MUST NOT wedge unrelated sagas. (`NeedsRepair` is **FSM-terminal** — the automatic retry machine stops there, per the FSM above — but is **not a *resolved* state**: §17.16.1's unresolved-saga scan still loads it for crash-recovery and it is cleared only by operator repair or on the next process start (§17.16). An outlet-invoke divergence (§6.2.4) can therefore stay unresolved until then — which is exactly why the concurrency reservation is released the moment the saga reaches `NeedsRepair`, rather than held until resolution.)

Commit retry budget: three retries (500 ms / 1 s / 2 s delays), then terminal `NeedsRepair` requiring operator action or process restart. No indefinite retry loop.

There is currently **no** secret-bearing saga; §9.4.3 stands as the contract any future secret-bearing saga MUST satisfy. The single saga — cross-context outlet invocation (§6.2.4) — is public-metadata-only: its journal and envelopes carry no bearer material (the outlet invocation carries a UCAN *index*, not the token). It marks resolution with `secret_bearing=false`, so no synchronous on-disk evidence overwrite is required. (Standing-pair creation is not a saga and journals nothing — §5.15.8.)

### 5.15.5 Governance is Single-Context

All governance actions in ADR-031 run single-context. Governance never requires cross-context coordination; if it appears to, that is a spec bug to be surfaced rather than a saga to be designed.

### 5.15.6 Identity Scope

Per-identity resources (KeyPackage pool, wrapping keys, recovery state) are owned at the identity level, not the context level. An operation executing against a context `X` held by identity `A` MAY read `A`'s per-identity state and MUST NOT read any other identity's per-identity state directly. Cross-identity *coordination spanning 2+ context-actors* executes as a saga (§5.15.4), though no current operation requires it: identity-key migration (the §9.12 Compromise Recovery Protocol / migration-proof flow) is a single-identity governance flow, not a saga, and cross-identity custody handover of context key material does not exist (it is a security violation under §5.11A.6 — encryption-as-access-control means access is gained by joining, never by receiving group state out-of-band).

### 5.15.7 Send-Sequence Reservation

An implementation that assigns monotonically increasing send-sequence numbers MUST guarantee that a sequence number becomes durable (consumed) if and only if the corresponding encrypted payload has been handed to the transport layer for transmission. Any terminal outcome prior to transmit — including encryption failure, caller-side cancellation, timeout, operation panic, or early error return — MUST release the sequence number back into the sequence pool.

The reference implementation uses an RAII reservation guard (drop-on-not-commit). Non-Rust reference implementations MUST use an equivalent mechanism that is robust against panic, exception propagation, and cancellation; language-specific `try/finally` approaches MUST cover every terminal path in the operation.

A receiver MAY observe gaps in the send-sequence of a peer (for example, a legitimate send-then-crash where transmission occurred but the acknowledgment was lost). Receivers MUST treat gaps as non-anomalous for the purpose of anti-replay: monotonic advancement of a high-water mark is the only requirement.

See ADR-049 for the reference-implementation mechanism and rejected alternatives.

### 5.15.8 Standing-Pair Creation (Single-Context Async)

A **standing pair** is the `bilateral-persistent` context two identities create on first contact (§5.12.6). It is one context with two members and one running context (§5.16), so its creation is ordinary single-context creation and not a cross-context saga (§5.15.4).

- **Pair digest.** A standing pair's genesis record carries `pair_digest = SHA-256("SCP-STANDING-PAIR-V1:" ‖ id_lo ‖ id_hi)`, over both members' 32-byte identifiers in ascending byte order (§5.16.6). Its `context_id` derives from its `genesis_hash`, as every context's does, so no party computes a pair's `context_id` before a genesis record exists.
- **Epoch retention.** A standing pair's `c` carries `epoch_retention` `STANDING_PAIR_EPOCH_RETENTION` (8, `09-security-model.md` §9.18.6), because only the instantiating party builds the pair's genesis, and the other party's epoch secrets are not that party's to size.
- **Index.** Each member keeps a standing index from `pair_digest` to `context_id`. `standing_context(peer)` returns the indexed context, or starts the creation flow below when the index holds none.
- **Who instantiates.** A genesis record for a pair is valid only when `id_lo` is one of its operators, or when it ends with `id_lo`'s consent over its `genesis_hash` (§5.16.6, "Standing pair"), and every operator of a pair's genesis is `id_lo` or `id_hi`. A party that runs no node on a computer instantiates no pair; as `id_lo` it signs consent over a genesis record that `id_hi` builds.
- **First valid genesis.** Each party accepts the first valid genesis record for its pair that it joins, and indexes it. Two valid genesis records for one pair exist only when `id_lo` signed both, as operator or by consent, and the other party sees both genesis records.

**Creation flow.**
1. **Checks.** The instantiating party A checks that `peer` differs from its own identifier, that `peer` resolves to a key state listing a key `Current` in the `#active` role (`03-identity.md` §3.10.4), that `peer` is not blocked, and that the `bilateral-persistent` template params are well formed (§5.12.1). A self-pair gets the generic rejection any malformed peer identifier gets. A standing pair between two identities that one operator controls earns no §9.3 participation credit, under §9.3's rule that a participation record counts only from a context the counting identity did not itself create.
2. **Genesis and start.** A builds a genesis record with `pair_digest` set, obtains `id_lo`'s consent when A is `id_hi`, and starts its running context (§5.16.2, "Start").
3. **Add.** A submits an Add of B from B's published KeyPackage. After it finalizes that Add, the running context delivers B's `InvitationBundle` to B's invitations routing ID (§5.12.3.3).
4. **Consent gate on receipt.** B applies these checks, in order, before it installs anything:
   - (a-1) **Key-continuity standing.** B holds a resolution of A's key-event log that is fresh under `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` (`09-security-model.md` §9.18.7) and reads A's `ContinuityStanding` (`09-security-model.md` §9.11). Where that resolution fails, or §9.11's gate list withholds the auto-accept, B routes the invitation to the manual path and surfaces the standing and its reason.
   - (a0) **Pair agreement.** B recomputes `pair_digest` from its own identifier and A's, and rejects a bundle whose genesis record carries another `pair_digest` or is not valid for the pair, or whose `c` carries an `epoch_retention` other than `STANDING_PAIR_EPOCH_RETENTION`.
   - (a) **Block list.** B refuses when A is globally blocked (§3.7.1 `is_globally_blocked`).
   - (b) **Default-deny for strangers.** B auto-joins only when A is on B's `known_did` allowlist (§5.12.2); otherwise B joins only after explicit human approval. A conformant SDK MUST NOT let an `AutoAcceptPolicy` override this deny, which carries the intent of §5.12.2's outlet-bearing rule, because the pair's `memory_scope` is `full` (§5.12.1).

   On accept, B runs the validation of §5.12.3.1 and joins. On reject, B installs nothing and sends no reply.

#### Threat model and operational contracts

**Block-privacy (consent-on-receipt).** B applies consent when it receives the invitation, so a blocked or unapproved initiator receives no rejection, and a decline is indistinguishable from an offline, slow, or blocking peer. This closes the reply oracle only: A's fetch of B's published KeyPackage precedes the gate and is visible to nodes.

**Wire-observable solicitation.** An invitation travels at B's publicly computable invitations routing ID before B's consent gate runs, so nodes observe first-contact solicitation and the addressee. The invitation's content stays HPKE-encrypted to B.

**Ok-return contract.** A successful `standing_context(peer)` return means the pair's context exists and B's Add is finalized. It does not imply that B joined. Get-or-create returns the identical handle type whether it created or found the pair, and no binding adds a create-vs-found or `peer_joined` discriminant, because a uniform `Ok` keeps the return from telling A whether B declined. The only non-`Ok` outcomes are genuine failures: a malformed or self peer identifier, or a peer that A itself blocked.

**A peer that never joins.** A pair whose peer never joins stays a one-member context under its operators, and `close_context` ends it (§5.12.6).

**Anti-spam rate limit.** B MUST rate-limit inbound standing-pair invitations per initiator identity at the consent gate, with a default cooldown of 60 s and a floor of 1 s. A fleet of fresh identities each sending one invitation passes the per-identity cooldown, and step 4(b) turns each into at most one approval prompt, never a silent join; §9.3's per-identity minting cost bounds the fleet.

Cross-refs: §5.12.6 (standing contexts and the contact graph), §5.12.1 (`bilateral-persistent` template), §5.12.2 (`AutoAcceptPolicy`), §5.12.3.3 (invitation delivery), §5.16.6 (genesis record and the standing-pair validity rule), §3.7.1 (block list), §9.3 (Sybil resistance), §9.11 (continuity standing).

## 5.16 Running Context, Operators, and Member Clients

This section defines a running context, a context's operators and operator set, a context's genesis record, and a member client. Where another passage of this spec gives a member's SDK its own copy of a context's state, has a node order or sign a context's records, or lets a member finalize a Commit, this section governs.

Every hash in this section is SHA-256 and every integer is big-endian. `BE32(len(x)) ‖ x` encodes each variable-length field. An identifier field holds an identity's 32-byte identifier. A `host_key_id` field holds the 32-byte `key_id` of a host key (`09-security-model.md` §9.5), and a reader takes the 2,689-byte public key from the event of that operator's key-event log that installs it (`09-security-model.md` §9.7.4.2 definitions, field 13). Every signature field is the 4,732-byte composite signature field of `09-security-model.md` §9.5, and a verifier rejects one whose P-384 part has a high `s`. Where a rule says a key signs a digest, the key signs the bytes that digest covers (`09-security-model.md` §9.5, "Composite signature"). Every HPKE use validates the recipient key and `enc` under `09-security-model.md` §9.5.

### 5.16.1 Where a Context Runs

- A context runs in a node, and a node runs on a computer. A context never runs on a phone.
- Each context has exactly one running instance, its running context. A node hosts any number of running contexts, and a node need not host any.
- When a computer is off, every context it hosts is unreachable.
- A node gives each running context it hosts storage, a network route, and its host computer's key custody. A node holds no key of a context and signs nothing for a context. A node orders, admits, refuses, reads, and verifies none of a context's traffic or data.
- A node routes each inbound connection to a running context by `route_id = SHA-256("SCP-CONTEXT-ROUTE-V1:" ‖ genesis_hash)`, which a connection's first bytes, `"SCP-ROUTE-V1" ‖ route_id`, carry in clear. A node carries each such connection as ciphertext it cannot open.
- This protocol does not identify who owns a host computer. Moving a running context to another computer is not a governance action.
- An SDK on a computer MAY start a node that hosts contexts. That SDK's member side reaches each hosted context over a context link (§5.16.7), as a remote member does, and reads no hosted context's state directly.
- A broadcast context (§5.14) runs as a running context under its operators, as an encrypted context does. A broadcast subscriber holds no MLS leaf. It proves a context link in subscriber mode (§5.16.7, "Context link"), and each of its submissions carries a subscriber envelope in place of an MLS message (§5.16.5, "Submission").

### 5.16.2 Running Context

A running context is its context's one authority. It holds its context's state, its MLS group secrets included, and it acts under its operators (§5.16.4). A running context does each of these:

1. **Orders Commits.** It totally orders submitted Commits, and it appends exactly one Commit per MLS epoch. It picks that Commit by class first, a Remove before a re-join and a re-join before an arrival, and by arrival order within a class, except at the epoch in force at a host-change or move record: that epoch's Commit is its context leaf's Replacement, and it refuses every member Commit for that epoch with reason 1 (§5.16.3, "Replacement"). It refuses every other Commit submitted for that epoch. A Commit's proposals decide its class (§5.16.5, "Submission"):
   - a Commit that carries a Remove proposal is a Remove, unless that proposal removes a lost leaf in a re-seat (§5.16.7) or a leaf of the returning identity in a return Commit (§5.16.8);
   - a re-seat, the return Commit of a suite move (§5.16.8), or an Add that re-admits a member of a re-founded predecessor context into its successor, is a re-join; such an Add is the Add of an executing `AddMember` Commit whose `side` carries its joiner's inclusion proof (§5.16.5, "Submission");
   - every other Commit is an arrival.

   Commits that a context leaf authors (§5.16.3) and Commits that members submit share one per-epoch order.
2. **Orders application messages.** It appends application messages in arrival order. A member derives no message order of its own.
3. **Admits members.** It admits a joiner by finalizing an Add that a member submits, or that its context leaf authors (§5.16.3). It finalizes an Add only when governance and admission policy admit that joiner (`07-trust-validation-and-capabilities.md` §7.3.2.1), when that joiner's KeyPackage passes `09-security-model.md` §9.7.1 checks and carries no consumed reference, and when that joiner holds at most `MAX_LEAVES_PER_IDENTITY` leaves after that Add. Adds that the founding Commit (§5.16.3; §5.16.6, "Founding region") carries pass `09-security-model.md` §9.7.1 checks and that leaf cap, and no admission policy applies to them. After it finalizes an Add, it delivers a join bundle to that joiner (§5.16.6). It refuses every submission from a sender it has not admitted.
4. **Drops a removed member's role capabilities.** When it executes a Remove, it drops a removed member's role capabilities in that same step, together with every other per-identity role field §5.6.1 names. A Remove needs no accompanying revocation.
5. **Executes governance.** It evaluates each governance proposal and vote that members submit, under its context's governance model (§5.9), and it executes each approved action. An executed action that changes MLS state becomes a Commit that its context leaf authors. Consequence rules and periodic consequences (`07-trust-validation-and-capabilities.md` §7.3.7) run in a running context.
6. **Enforces its capability ceiling.** It checks every submission against its context's capability ceiling (§5.3).
7. **Processes its context's private data.** It decrypts each application message's MLS layer. It opens each message's sender-key layer with sender keys that members seal to its context leaf (§5.16.7, "Sender keys"). A context leaf is no identity a member can block. A running context answers no sender-key request.
8. **Stores its context's content encrypted at rest.** It draws a random 32-byte storage key and seals every object it stores under a key derived from it:

   ```text
   storage_key_seal = HPKE Base(pk_r = leaf operator's current host_wrap_key,
                                info = "SCP-CONTEXT-STATE-WRAP-V1:" ‖ genesis_hash ‖ BE64(state_key_seq),
                                aad = "", pt = storage_key)          // enc (1,665) ‖ ct (48)
   storage_key_wrap = storage_key_seal ‖ Sign(leaf operator's current host key,
                                SHA-256("SCP-CONTEXT-STATE-WRAP-SIG-V1:" ‖ genesis_hash ‖ BE64(state_key_seq)
                                        ‖ SHA-256(storage_key_seal)))
   object_key       = HKDF-Expand(storage_key, "SCP-CONTEXT-STORE-V1:" ‖ BE8(object_kind) ‖ object_id (32), 32)
   id_key           = HKDF-Expand(storage_key, "SCP-CONTEXT-STORE-ID-V1", 32)
   ```

   It stores its storage key only as `storage_key_wrap`, and it opens that wrap through its host custody's `decapsulate` operation, only after the wrap's signature verifies under its own host key. Without that signature, a party that can write the node's disk could seal a storage key of its own choosing to the public host wrapping key. `state_key_seq` counts storage keys from 0. `object_kind` is one byte naming an object's kind, and `object_id` is HMAC-SHA-256(`id_key`, an object's name), so a party without its storage key cannot test whether a name is stored. A node's storage still shows how many objects of each kind a running context stores, their sizes, when it rewrites them, and, through `state_key_seq`, which it keeps in clear, how many times it replaced its storage key. Each write seals an object with AES-256-GCM under its `object_key` with a fresh random 96-bit nonce stored beside its ciphertext and with `aad = genesis_hash ‖ BE64(state_key_seq) ‖ BE8(object_kind) ‖ object_id`, and fewer than 2^32 writes go to one `object_key`. The store counts its writes under one storage key in a sealed meta object and refuses the write that would make the count reach 2^32. It counts from the value in the meta object it read when it opened, so a party that can write a node's disk can restore an older meta object and so reset the count: the bound of fewer than 2^32 writes to one `object_key` holds against every party that cannot write the store's file. A running context does not replace its storage key at every start to close that gap, because each replacement re-seals every stored object, and with random 96-bit nonces a nonce collision under one key needs on the order of 2^40 writes before its probability passes 2^-17. A node's storage therefore holds only ciphertext of a running context's state. A party that writes a node's disk can restore an older sealed object, delete an object or restore an older store. The store detects two of these: it refuses to open when its meta object is deleted, or when the only wrap it stores is deleted. It stores two wraps after a replacement of its storage key commits and before that replacement's cleanup deletes the retired key's wrap; a party that writes a node's disk in that window and deletes the new wrap leaves a file whose highest wrap is the retired key's, beside rows the retired key cannot open. That wrap opens the file only through the host key it was sealed to, and an open through that host key deletes those rows as rows of another `state_key_seq`, which restores the older store. It detects none of the rest; item 10's rebuild repairs its chain.
9. **Replaces its storage key.** On each of these events it draws a new storage key, increments `state_key_seq`, re-seals every stored object under keys derived from that new key, wraps that new key only to its current leaf operator's current host wrapping key, and then deletes every old wrap and old ciphertext and zeroizes its old storage key:
   - an operator change;
   - a rotation, retirement, or compromise mark, in an operator's own key-event log, of a host key that this operator's current host assignment for its context names;
   - a move.

   An old storage key and the objects sealed under it stay recoverable, from bytes a node's disk keeps after deletion, to whoever later holds the host wrapping key that key was wrapped to; they become unrecoverable once its host custody destroys that host wrapping key (`09-security-model.md` §9.7.4, "Key destruction"). On a crash between re-sealing and deleting, a Resume opens its highest `state_key_seq`. When an event also requires a new context leaf (§5.16.3), it replaces its storage key first and its context leaf second, in one step, so it never writes a new leaf's private keys under an old storage key. When the event is a rotation, retirement or compromise mark of the host key its leaf operator's current host assignment names, it draws that new storage key only once a host-change or move record names a host key `Current` in that operator's host role, and it then wraps the new storage key to that record's `host_wrap_key`. It never wraps a storage key to a host wrapping key whose host key its leaf operator's key state, at its latest adopted state, does not list `Current` in a host role.
10. **Signs each position once.** At position p it signs only an entry it durably wrote at p, and it signs no second entry at p. It signs at no position at or below a highest position named in any member head it has read (§5.16.7), unless it holds that head's entry and both entry digests match. On every Resume and every Import, it reads members' published heads and rebuilds its chain from members' verified chain copies up to their highest head before it signs anything, and it re-derives every replay and consumption record that its rebuilt chain determines and takes no stored copy of one.
11. **Keeps current segment's epochs.** A segment is a run of chain positions that starts at position 0, at a Commit carrying a Remove proposal, or at the opening item of a suite move (§5.16.8), where a running context and every member delete the old group's secrets as §5.16.8 states. `ContextParams.epoch_retention`, a required genesis parameter (u32, at least 1), counts epochs that Commits other than context-leaf Updates create. A running context and every member keep every epoch secret of a current segment, epochs that context-leaf Updates create included, from whichever of its latest `epoch_retention` epochs that Commits other than context-leaf Updates create is oldest, onward, and delete every epoch secret of a segment at its next Remove, except that a running context keeps the `sender_data_secret` and `encryption_secret` (RFC 9420 §8) of its latest Commit's sending epoch until it merges its next Commit, so that a move export carries them and the importing context re-derives that Commit's handshake key from the secret tree (§5.16.2, "Move"); it decrypts no application message with them. A running context accepts an application message, or a resubmitted message, encrypted under any retained epoch of its current segment, and refuses one from an earlier segment, or from an epoch past that count, with reason 1. A running context authors no Update of its own leaf except those §5.16.3 "Replacement" requires, and a context leaf's own Updates start no segment, so they void no pending resubmission. A member treats a reason-1 refusal of an epoch inside that count as its own observation of an invalid item (§5.16.7). A member that joined by Welcome does so only for an epoch at or after the epoch its Welcome installed.
12. **Keeps block lists sealed.** A member's client sends its block list record to its running context, never as a chain item:

    ```text
    block_list_digest = SHA-256("SCP-CONTEXT-BLOCK-LIST-V1:" ‖ genesis_hash ‖ member (32) ‖ BE64(seq)
                                ‖ key_state_head (32) ‖ BE32(b) ‖ b × blocked (32))
    block_list_record = member ‖ BE64(seq) ‖ key_state_head ‖ BE32(b) ‖ b × blocked ‖ signature (4,732)
    sealed_block_list = HPKE Base(pk = leaf operator's current host_wrap_key,
                                  info = "SCP-CONTEXT-BLOCK-LIST-SEAL-V1:" ‖ genesis_hash ‖ member (32),
                                  aad = "", pt = block_list_record)
    ```

    The client takes `host_wrap_key` from the context's address record (§5.16.5), whose assignment names its `wrapping_key_id`. `blocked` lists identifiers in ascending byte order with no repeat, and `seq` increases with each list a member sends. A member's `#active` key signs `block_list_digest`. A running context accepts a block list record only when its signing key is `Current` in that member's `#active` role at its latest adopted state, `key_state_head` lies at or after a `key_state_head` that member's last accepted list carries, and `seq` exceeds that list's `seq`. A member's client resends its list on every change, and again after each move record and each leaf-operator change its verified chain carries. A member's client also resends its block list each time it opens a context link. No member and no joiner reads another member's block list. A running context keeps every block interval each member's lists record. A member's client seals a block list only when the leaf operator's key state, at the latest state that member has adopted for that operator, lists the host key its current assignment names `Current` in a host role, and otherwise refuses to seal with a typed error.

**Start.** A running context starts in one of three modes: `Found` for a context with no state, `Resume` for a restart on its host computer, and `Import` for a move. In `Found` mode, a running context founds its context's MLS group with the group ID SHA-256("SCP-MLS-GROUP-ID-V1:" ‖ `genesis_hash` ‖ `context_metadata_key`), 32 bytes, where `context_metadata_key` is the 32 bytes of the genesis `ContextParams`' `context_metadata_key` (§5.12.3.5), so every context has its own group ID, a joiner checks it (§5.16.6 check 2), and a node, which holds no `ContextParams`, cannot compute it. Before it starts in any mode, it checks that:
1. every genesis signature verifies (§5.16.6);
2. its leaf operator's key-event log, as its host SDK instance's `IdentityBackend` resolves it from at least three nodes, each read to exhaustion and each serving a valid chain, lists its leaf host key `Current` in a host role; the resolution does not end after one node, and the host's own node store counts as none of the three;
3. each operator's host assignment verifies and names a host key and a host wrapping key held for that operator on its host computer (§5.16.5, "Host key").

On any failure it refuses to start, with a typed error. In `Found` mode it founds its MLS group with its context leaf (§5.16.3), draws its join-time key (§5.16.7), appends the founding region of §5.16.6. In `Resume` mode it opens its storage key and loads its state. In every mode it then publishes an address record (§5.16.5) and accepts connections. A running context whose host key stops being `Current` in a host role, or stops being named by its operator's current host assignment, stops accepting submissions and reports a typed error to its host. A stopped running context still appends a host-change record whose assignment names a host key `Current` in its operator's host role and held in its host custody, and it accepts submissions again once its host key is `Current` in a host role and named by its operator's current host assignment.

**Move.** A move proceeds in four steps:
1. Each operator signs a new host assignment (§5.16.5) that names a host key and a host wrapping key on a new computer, and hands it to the running context with the 1,665-byte `host_wrap_key`, whose `wrapping_key_id` the running context checks against the assignment.
2. On its old computer, a running context stops accepting submissions, appends a move record that lists every operator's new host assignment, and refuses every later submission with reason 9.
3. It seals its full state as a move export:

   ```text
   move_seal   = HPKE Base(pk_r = new leaf operator's new host_wrap_key,
                           info = "SCP-CONTEXT-MOVE-V1:" ‖ genesis_hash ‖ new_host_key_id (32)
                                  ‖ old_host_key_id (32),
                           aad  = BE64(move_position) ‖ move_entry_digest (32),
                           pt   = full state)
   move_export = old_host_key_id (32) ‖ Sign(old host key,
                           SHA-256("SCP-CONTEXT-MOVE-SIG-V1:" ‖ genesis_hash ‖ new_host_key_id (32) ‖ old_host_key_id (32)
                                   ‖ BE64(move_position) ‖ move_entry_digest (32) ‖ SHA-256(move_seal))) ‖ move_seal
   ```
4. On a new computer, a running context starts in `Import` mode. It verifies that export's signature under the host key its `old_host_key_id` names, whose public key it takes from the old leaf operator's key-event log, before it opens the seal, and after it opens the seal it checks that its old leaf operator's assignment in force before that move record named that `old_host_key_id`. The signature alone proves only that the holder of that host key made it, so until that assignment check passes the running context treats the opened state as bytes an attacker may have chosen, and acts on none of it. It reads its head route under the join-time key its export carries, and takes as its head re-attestation the one its export carries or, when that one does not cover its move record, one it assembles from at least `operator_threshold` distinct operators' signatures there that cover its move record (§5.16.5, "Head re-attestation"); it verifies that re-attestation, and it signs nothing until its rebuild under item 10 is done. It accepts each imported entry only when at least `operator_threshold` distinct operators of an operator set in force at its position sign it, each under a host key that this operator's assignment in force at that position names, and each signature checked under attribution (§5.16.5), except entries a head re-attestation covers (§5.16.5, "Head re-attestation"). It checks its genesis signatures as log-anchored evidence. It checks that its last chain entry is that move record, that its move record's assignments name host keys and host wrapping keys held for each assignment's operator on its host computer (§5.16.5, "Host key"), and that each of those assignments is its operator's current assignment at its latest adopted state. It checks that its imported MLS group's epoch is the epoch that the last Commit on its imported chain created, and that the group's `0xFF02` extension is the extension that Commit's GroupContextExtensions proposal sets (§5.13.3 rule 11). When the last item of its imported chain that created an epoch is an opening item (§5.16.8), it checks instead that the group's MLS epoch is 1, and that its group ID, ciphersuite and extensions are those of the ReInit proposal at the position before; it decrypts that ReInit Commit under the two secrets of its sending epoch that the export carries, and deletes them after this check. It checks the state it imported against that extension under §5.13.3 rules 1 to 10, 12 to 15 and 17. It derives every value that the checked governance state determines, its `member_capabilities` cache included (`07-trust-validation-and-capabilities.md` §7.2.1), from that state, and takes no imported copy of such a value. It keeps every replay and consumption record its move export carries: spending nonces, caveat counters (`07-trust-validation-and-capabilities.md` §7.3.8) and per-sender sequence floors. On any failure it refuses to start, with a typed error. It treats that import as a restore under item 10, draws a new storage key, and replaces its context leaf (§5.16.3), all before it signs anything or accepts any submission. It reads the GroupContextExtensions proposal of its imported chain's last Commit by decrypting that Commit's `PrivateMessage` from its imported chain under the secrets of that Commit's sending epoch, which its move export carries, and never from a decrypted copy that its move export carries. Only the old leaf operator's host key authenticates a move export, so a party that holds that key after a compromise of the old host computer's custody can sign a move export whose state it chose, and §5.13.3's rules 1 to 10, 12 to 15 and 17 are the only checks on that state.

A move record's digest is:

```text
move_record_digest = SHA-256("SCP-CONTEXT-MOVE-RECORD-V1:" ‖ genesis_hash (32) ‖ BE64(position)
                             ‖ BE32(m) ‖ m × assignment_digest (32))
```

`position` is a move record's chain position. `m` counts operators, and `assignment_digest` (§5.16.5) appears once per operator, in ascending byte order of operator identifiers. An old host stops serving and deletes its state when it is shown a chain entry that a new host signed past that move record.

### 5.16.3 Context Leaf

A running context founds its context's MLS group with a leaf of its own, its context leaf, and never joins that group.

- **Keys.** A running context generates a context leaf's keys: a fresh MLS signature key (`09-security-model.md` §9.5), an HPKE encryption key, and a distinct `0xFF01` wrapping key. A context leaf never joins by Welcome, so it has no init key, and its `0xFF03` attestation's `init_key` field carries its `leaf_encryption_key` (`09-security-model.md` §9.5.2 field 4). That attestation binds those keys to its leaf operator's identifier, names `signing_key_id` `"#host"`, names its leaf operator's attesting host key as `active_key`, and that host key signs it (§5.16.5). A host key never signs MLS content.
- **Group context fields.** A context's `0xFF02` extension (§5.13.3) carries five members for its running context in its RFC 8785 form, each byte-string member a JSON string holding lowercase hex of its bytes: `genesis_hash` (32 bytes, §5.16.6); `context_leaf_index`, a number; `context_leaf_key` (32 bytes), the `key_id` of its context leaf's attesting host key; `join_key_hash` (32 bytes, §5.16.7); and `operator_set_hash` (32 bytes), computed over its operator set and host assignments in force (§5.16.4). A member identifies a context leaf by `context_leaf_index` and `context_leaf_key` together, never by a credential alone. A group context keeps `genesis_hash` unchanged for that group's whole life.
- **Reserved fields.** Only a Commit that a context leaf authors changes `context_leaf_index`, `context_leaf_key`, `join_key_hash`, or `operator_set_hash`. A running context refuses a member Commit that changes any of them with reason 6, and every member rejects one. A running context that refuses a Commit for more than one reason gives the lowest reason number that applies.
- **No member's act.** A signature under a context leaf counts as no member's act: no vote, no proposal, no application message attributed to an identity, and no own-device Commit.
- **What it authors.** A context leaf authors only the Commits of this closed list, each of which its running context executes. Every member rejects a Commit that a context leaf authors and that fits none of them (§5.16.7 check 5). `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6 names each one's class.
  - the founding Commit at position 2, which Adds one leaf for each genesis operator, from a KeyPackage that operator signs and delivers with its first host assignment, each passing `09-security-model.md` §9.7.1 checks (§5.16.6, "Founding region");
  - the executing Commit of each approved governance action (§5.9), an `AddMember` that re-admits a predecessor member into its successor included;
  - a consequence Commit (`07-trust-validation-and-capabilities.md` §7.3.7);
  - the TTL-close Commit (§5.10);
  - an Update of its own leaf alone, on an event "Replacement" names, never directly after another such Update unless a move or host-change record lies between them (§5.13.3, "Context update run");
  - a re-seat Commit on a recovered identity's signed request (§5.16.7, "Re-seat");
  - the ReInit Commit of a suite move (§5.16.8);
  - a return Commit, which gives a leaf to a member that a suite move left without one (§5.16.8).

  It also authors the opening item of a suite move (kind 0x12, §5.16.8), which founds the context's next MLS group and is no Commit any member receives.

  A running context delivers each Welcome as an invitation (§5.12.3.3). Four kinds are held, and every member rejects each: an operator change's executing Commit (§5.16.4; `00-open-questions.md` "Operator-change action"); a migration's tombstoning (§5.11A.5; "Governed changes that take effect when a clock period ends"); a response to member equivocation (`09-security-model.md` §9.9.3; "Response to member equivocation"); and a change a parent forces on a child, which includes each of the four `ParentGovernanceConfig` powers and the close of a child whose last parent closed (§5.13.1, §5.13.4, §5.13.5; "Changes a parent forces on a child context").

  It also authors context records that its running context appends to its chain, a saga's phase records among them. A context record (kind 0x11) is `BE8(record_type) ‖ body`:
  - 0x01 start: `BE32(m) ‖ m × assignment`, one assignment per operator, ascending by operator;
  - 0x02 host-change: one `assignment`;
  - 0x03 move: `BE32(m) ‖ m × assignment`, ascending by operator;
  - 0x04 baseline: `baseline_body` (§5.16.6);
  - 0x05 phase: a cross-context saga phase record (below).

  A reader rejects any other `record_type` and any bytes after a body. A context record's chain entry binds it to its context through `item_hash` and `entry_digest` (§5.16.5), and its operators' record signatures sign that entry.

  A phase record carries one step of a cross-context saga (`06-cross-context-communication.md` §6.2.4) from its sending context to a peer context:

  ```text
  phase_body   = saga_id (32) ‖ BE8(phase) ‖ to_genesis_hash (32) ‖ BE64(from_position) ‖ from_entry_digest (32)
                 ‖ previous_phase_digest (32) ‖ BE32(len(payload)) ‖ payload
  phase_digest = SHA-256("SCP-SAGA-PHASE-V1:" ‖ saga_id ‖ BE8(phase) ‖ from_genesis_hash (32) ‖ to_genesis_hash
                         ‖ BE64(from_position) ‖ from_entry_digest ‖ previous_phase_digest ‖ SHA-256(payload))
  ```

  `from_genesis_hash` is its sending context's `genesis_hash`, and `to_genesis_hash` its peer's. `from_position` and `from_entry_digest` name the entry before that phase record in its sending chain, so a phase record sits at `from_position` + 1. `previous_phase_digest` is the `phase_digest` of the saga's last phase record that its sender holds from either context, or 32 zero bytes for its first. `phase` is 0x01 Prepare, whose `payload` is the invocation envelope; 0x02 Prepared, with an empty `payload`; 0x03 Commit, with an empty `payload`; 0x04 Committed, whose `payload` is the receipt; or 0x05 Abort, whose `payload` is `BE16(reason)`. A reader rejects any other `phase`, and an Abort from a target context after its own Prepared: after Prepared, a target context sends only Committed. A running context sends each phase record to its peer in a SagaPhase frame over a peer link (§5.16.7, "Context link"). A receiving running context acts on a phase record only after it checks it as §5.16.7 "Peer link" states.
- **Members cannot remove it.** A running context refuses a member Commit that Removes or Updates a context leaf with reason 6, and every member rejects one. A context leaf leaves its group only when its context closes, is re-founded or makes a suite move.
- **Placement.** Every member rejects a leaf that a host-role key attests at any index other than its group's `context_leaf_index`.
- **Not a device.** A context leaf is no device of its leaf operator. It does not count toward `MAX_LEAVES_PER_IDENTITY` (`10-infrastructure-and-self-hosting.md` §10.8.1 item 7), and no rule of `09-security-model.md` §9.7.1 counts it as one of its leaf operator's leaves.
- **Replacement.** A running context replaces its context leaf, by an Update path that gives a new leaf fresh keys, on each of these events: before a leaf's attestation expires; in an operator change's executing Commit; after a rotation or compromise mark, in its leaf operator's key-event log, of its leaf operator's attesting host key; after a move; and after each host-change record. Each time, it first replaces its storage key (§5.16.2 item 9). A host key that is `Current` in its leaf operator's host role and named by that operator's current host assignment attests each new leaf. Any Commit that a context leaf authors may carry the replacement except the founding Commit, which replaces no context leaf, because its running context created that leaf with the group in the epoch before it.

  After a host-change record or a move record at position q, the first Commit after q is a context-leaf Commit whose UpdatePath gives its context leaf a new signature key with a new `0xFF03` attestation, and the `operator_set_hash` it sets covers the assignments in force at its own position (§5.16.4), which include those of every host-change or move record between q and that Commit. Every member rejects any other Commit there, as part of §5.16.7 "What it verifies" check 5. Each host change, by any operator, therefore costs one leaf replacement: fresh leaf keys, a new `0xFF03` attestation, and a storage-key replacement before it (§5.16.2 item 9). A member item between q and that Commit is checked as every item is: its record signatures against the assignments in force at its position, which that record set (§5.16.5, "Acceptance"). No acceptance check reads `operator_set_hash`, and no Add lies between q and that Commit. A running context refuses a member Commit for the epoch in force at q with reason 1, because its replacement is that epoch's Commit.

### 5.16.4 Operators and Operator Set

- **Operator.** An operator is an identity that claims an operator role for a context by giving its identifier when that context is instantiated and by signing that context's genesis record (§5.16.6).
- **Operator set.** A context's operator set is a list of operators, a signature threshold `operator_threshold` from 1 to that list's length, and a leaf operator from that list, whose host key attests a context leaf (§5.16.3). A genesis record names a context's first operator set. An operator set's digest is:

  ```text
  set_digest = SHA-256("SCP-CONTEXT-OPERATOR-SET-V1:" ‖ BE32(operator_threshold) ‖ BE32(n) ‖ n × operator (32) ‖ leaf_operator (32))
  ```

  with its `n` operators in ascending byte order.

  A context's group context carries its running operators' digest:

  ```text
  operator_set_hash = SHA-256("SCP-CONTEXT-OPERATOR-SET-V2:" ‖ BE32(operator_threshold) ‖ BE32(n) ‖ n × operator (32) ‖ leaf_operator (32)
                              ‖ BE32(m) ‖ m × assignment_digest (32))
  ```

  Its operator set is the one in force at a position, and each `assignment_digest` (§5.16.5) is that of the assignment in force there for one operator, the one that the last start, host-change or move record at or before that position carries for it, and at position 0 the one that the start record at position 1 carries for it (§5.16.5, "Acceptance"). `m` equals `n`, and the digests follow the operators' ascending byte order. `set_digest` stays the digest that an operator claim and an outlet interface carry, and a genesis record's `genesis_hash` commits to it (§5.16.6).
- **Operators are members.** Every operator is a member of its context from position 2 onward. A running context refuses a Remove of an identity that is still an operator. An operator change that drops that identity finalizes first, and one governance action may carry both, with its operator change applied first within one Commit.
- **Operator change.** An operator change is a governance action (§5.9) that a running context verifies before it executes it. An operator change names a new operator set. For each added operator it carries an operator claim and a host assignment (§5.16.5), and, for an added operator that holds no leaf, a KeyPackage. An added operator's `#active` key signs its claim. A running context accepts a claim only when its signing key is `Current` in that operator's `#active` role at `key_state_head` and at that context's latest adopted state for that operator. A member verifies a claim in its chain as log-anchored evidence at `key_state_head` (`09-security-model.md` §9.7.1):

  ```text
  claim_digest = SHA-256("SCP-CONTEXT-OPERATOR-CLAIM-V1:" ‖ genesis_hash ‖ operator (32) ‖ key_state_head (32)
                         ‖ BE64(head_position) ‖ head_entry_digest (32) ‖ set_digest (32)
                         ‖ BE8(len(role_name)) ‖ role_name)
  ```

  `role_name` is the role the operator change gives its operator, so the added operator's own signature covers its role. `head_position` and `head_entry_digest` name a last chain entry its claimant verified, and `set_digest` names a new operator set. An operator change's executing Commit replaces a context leaf (§5.16.3), and its running context replaces its storage key first (§5.16.2 item 9). Members apply a new operator set from position p + 1, where p is that executing Commit's position. No `GovernanceAction` variant defines an operator change, so no member can derive its executing Commit's leaves (`00-open-questions.md`, "Operator-change action"). Until that entry is settled, no running context executes an operator change, and every member rejects a Commit that changes the operator set in force.
- **Refusals.** A running context refuses an operator change with reason 13 when it would leave fewer operators than its threshold, would remove its leaf operator without naming a new one, names an operator with no host key `Current` in a host role and no signed host assignment, carries a claim naming a different `set_digest`, or names an identity holding no leaf without carrying that identity's KeyPackage.
- **Root recovery.** After an operator recovers its root key, it signs a new operator claim for its existing role at a current chain position, and members then verify that operator's genesis role through that claim.

### 5.16.5 Host Keys, Host Assignments, Records, and Record Signatures

**Host key.** A host key is a composite signing key (`09-security-model.md` §9.5) held in a host computer's key custody and listed in its operator's key-event log in a host role, with the lifecycle `09-security-model.md` §9.7.4 states for host keys. Each host-role entry also lists the `host_wrap_key_id` of a host wrapping key, an MLKEM1024-P384 key in that same custody. `host_wrap_key_id` is the `wrapping_key_id` of `09-security-model.md` §9.5 over that key.
- A host key carries no per-context scope. One host key serves every context that its operator assigns to its host computer.
- An identity may list several host keys `Current` at once.
- An operator lists, rotates and retires its host keys with `03-identity.md` §3.10.10's `add_host_key`, `rotate_host_key` and `retire_host_key`, each a `KeyState` its standing root signs.
- A host key's fingerprint is `host_key_fingerprint`, the first 20 bytes of `SHA-256("SCP-HOST-KEY-FINGERPRINT-V1:" ‖ operator (32) ‖ host_key_id (32) ‖ host_wrap_key_id (32))`, where `host_key_id` is the host key's `key_id`, `host_wrap_key_id` is the host wrapping key's `wrapping_key_id` (`09-security-model.md` §9.5), so a device that confirms a key event computes the fingerprint from that event's bytes, and `operator` is the identity that lists the pair, in the form a host assignment carries. It has that one 20-byte form wherever it is displayed, passed or compared. `host_key_generate(operator)` returns it beside the pair's public keys, and the host surface displays it. `add_host_key` and `rotate_host_key` take, as a required argument, the fingerprint the caller read from the generating host computer, and refuse a pair whose fingerprint for the listing identity differs (`03-identity.md` §3.10.10).
- A host computer records, beside each host key and host wrapping key it generates, the operator for which `host_key_generate` generated that pair. A key counts as held for an operator only when that record names that operator and the computer's custody holds the key. A running context signs a record or attests a context leaf for an operator, and wraps a storage key to an operator's host wrapping key, only under a pair held for that operator, and it counts a key as held for an operator ("Start" check 3, a host-change record, a move import) under this rule alone.
- A host computer that refuses an assignment at "Start" check 3, at a host-change record or at a move import (§5.16.2, "Move" step 4) names one of two causes: `HostKeyHeldForAnother`, when it holds the named key for another operator, and `HostKeyNotHeld`, when it does not hold the named key. An operator whose host computer refuses its assignment drops the named key as `Compromised` when that computer holds the key for another operator, or when no host computer of that operator holds the key for that operator, because another party can then sign records under it that are attributed to that operator ("Attribution"). When another host computer of the operator holds the key for it, the operator drops nothing and assigns a key the refusing computer holds for it.
- A host key attests only a context leaf (§5.16.3) and signs only records of contexts that its operator's host assignments name. No member treats a host key as its operator's member device.

**Host assignment.** An operator names, in a host assignment, a host key and host wrapping key that one context runs under:

```text
assignment_digest = SHA-256("SCP-CONTEXT-HOST-ASSIGN-V1:" ‖ genesis_hash (32) ‖ operator (32) ‖ BE64(assign_seq)
                            ‖ host_key_id (32) ‖ host_wrap_key_id (32) ‖ key_state_head (32))
assignment        = operator ‖ BE64(assign_seq) ‖ host_key_id ‖ host_wrap_key_id ‖ key_state_head ‖ signature (4,732)
```

- An operator's `#active` key signs `assignment_digest`. One host-role entry of that operator's key state at `key_state_head` lists `host_key_id` and `host_wrap_key_id` together. An assignment is 4,868 bytes. An assignment carries neither public key: the operator's key-event log carries the host key, and a party that seals to the host wrapping key takes it from the address record ("Address record" below) or, for a running context, from the operator that hands it the assignment, and in both cases checks that key's `wrapping_key_id` against the assignment first.
- A reader accepts an assignment as its operator's current assignment, or in a live record ("Acceptance"), only when its signing `#active` key is `Current` in that operator's key-event log when that reader accepts it and the assignment is not void. A member checks an assignment that a start, host-change or move record carries in a record it checks as log-anchored evidence, at that assignment's `key_state_head` and without the later-`Compromised` test, because that record counts only under record signatures of host keys whose `Compromised` test still applies (`09-security-model.md` §9.7.1), and a later event that voids that assignment leaves it in force at that record's position. A verifier checks an assignment that founding evidence or an equivocation or drop proof carries the same way (`09-security-model.md` §9.9.3). A carried assignment whose signing `#active` key was later rotated or retired still verifies as log-anchored evidence, and it is not its operator's current assignment, which the attestation-class rule of this item's first sentence decides.
- A reader orders an operator's valid assignments by its key-event log's position of each assignment's signing key state first, and by `assign_seq` second. An assignment is void for a reader when its `key_state_head` is not an event on that reader's adopted key-event log, when an event after its `key_state_head` on that log lists its signing `#active` key in a condition other than `Current`, or when a `RootRecovery` follows its `key_state_head` on that log. A key's drop is final (`09-security-model.md` §9.7.4.2 R3), so no later event lists that key `Current` again, and so an assignment void because a later event dropped its signing `#active` key stays void. An event that keeps the signing `#active` key `Current` and adds, rotates or retires a host key voids no assignment; a host key such an event drops stops counting under this item's last sentence. After an operator rotates its `#active` key or marks it compromised, that event voids every assignment the old key signed, so the operator signs, with its new `#active` key, a new host assignment for every context it operates, and each running context appends that assignment in a host-change record (§5.16.2, "Start"; "Head re-attestation"). A routine rotation carries the same duty as a compromise mark, because a signature carries no time: an assignment the old key signed cannot be told from one that a holder of the old key signed later under an old `key_state_head`. An operator's current host assignment for a context is its highest-ordered valid assignment among the assignments that reader holds from its own verified chain and from records it accepted under "Acceptance" or under "Address record", and from node-list records it accepted under `09-security-model.md` §9.6.3; an assignment that reaches a reader only in a record that reader rejected counts for nothing. An operator whose highest-ordered assignments void each other has no current host assignment until it signs a valid assignment of a higher order, because falling back to a lower-ordered assignment would make a host key that the operator replaced current again. Two valid assignments are the same assignment when their `assignment_digest` values are equal, because that digest covers every field but the signature, so an assignment signed again over the same fields is the same assignment. Two valid assignments by one operator for one context with equal order and different `assignment_digest` values void each other and prove that operator's equivocation, whichever field differs. A host key that a current assignment names counts only while it stays `Current` in its operator's host role.
- A running context's chain carries each operator's first assignment in a start record at position 1, and each later assignment in a host-change record or a move record.
- Every member rejects a host-change record whose assignment is not ordered above its changing operator's assignment in force before that record, and a move record any of whose assignments is not ordered above that operator's assignment in force before it, ordered as this list states.

**Submission.** A member client sends each submission in this form:

```text
ad              = "SCP-SUBMIT-AD-V1:" ‖ BE8(kind) ‖ BE8(class) ‖ BE64(head_position) ‖ head_entry_digest (32)
                  ‖ BE64(sender_seq) ‖ side_hash (32)
submission      = BE8(1) ‖ BE8(kind) ‖ BE8(class) ‖ genesis_hash (32) ‖ sender (32) ‖ BE32(leaf_index)
                  ‖ BE64(sender_seq) ‖ BE32(len(side)) ‖ side ‖ BE32(len(mls)) ‖ mls
submission_hash = SHA-256(submission)
```

- `mls` is an RFC 9420 MLSMessage whose `authenticated_data` begins with `ad`, so a running context reads `kind` and `class` before it decrypts, and no one can alter them. For kind 0x02 or 0x03, `authenticated_data` is `ad` alone, 99 bytes. For kind 0x01, it is `ad` followed by the Commit's governance leaf block (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Wire placement"), 99 + 32,805 = 32,904 bytes. A context Commit (kind 0x10) carries no `ad`, and its `authenticated_data` is its block alone. A re-seat request (kind 0x04) carries no `mls`, so it has no `ad`. A resubmission (kind 0x05) carries its inner submission whole, and a running context and every member check that inner submission's `mls` and `ad` as its own `kind` requires. A running context refuses with reason 11, and every member rejects, a member item whose `authenticated_data` has another length.
- A running context refuses with reason 11, and every member rejects, a submission or a context leaf's item longer than `MAX_ITEM_BYTES` (`09-security-model.md` §9.18.11).
- A broadcast subscriber holds no MLS leaf, so its submission sets `sender` to its identifier and `leaf_index` to 0, and carries a subscriber envelope in place of `mls`:

  ```text
  subscriber_digest   = SHA-256("SCP-SUBSCRIBER-SUBMIT-V1:" ‖ genesis_hash ‖ sender (32) ‖ key_state_head (32)
                                ‖ ad (99) ‖ SHA-256(payload))
  subscriber_envelope = ad (99) ‖ key_state_head (32) ‖ signature (4,732) ‖ BE32(len(payload)) ‖ payload
  ```

  A subscriber's `#active` key signs `subscriber_digest`. A running context accepts a subscriber submission only when its signing key is `Current` in that subscriber's `#active` role at `key_state_head` and at that context's latest adopted state for that subscriber. It refuses with reason 4 a subscriber submission whose envelope verifies at `key_state_head` and whose signing key that latest adopted state lists other than `Current`. A member verifies a subscriber item in its chain as log-anchored evidence at `key_state_head` (`09-security-model.md` §9.7.1). A subscriber keeps its own sequence from 0. A running context and every member reject a subscriber item whose `ad` fields differ from its header. A subscriber submission is kind 0x02, and its `class` is 0. The pairing of kinds with MLS content types reads `mls`, so it does not apply to a subscriber submission, which carries a subscriber envelope in place of `mls`.
- `kind` is one of: 0x01 Commit; 0x02 application message; 0x03 governance proposal or vote; 0x04 re-seat request (§5.16.7); 0x05 resubmission (§5.16.7). A sixth kind, 0x06, is a suite package (§5.16.8), which never becomes a chain item. A context leaf's items use kind 0x10 for a context Commit, 0x11 for a context record and 0x12 for the opening item of a suite move. A context Commit's item is `BE8(class) ‖ BE32(len(side)) ‖ side ‖ BE32(len(mls)) ‖ mls`, with `side` as for kind 0x01 and `mls` its MLSMessage.
- Kinds 0x01 and 0x10 carry an MLSMessage whose `content_type` is `commit`, and kinds 0x02 and 0x03 carry one whose `content_type` is `application`. A running context refuses any other pairing with reason 11, and every member rejects a chain item that holds one. A running context places a submission in its `class` (§5.16.2 item 1) only after the sender's signature over `FramedContentTBS` (RFC 9420 §6.1) verifies. Until then the submission ranks below every class a verified submission can hold, the arrival class included.
- `class` is 1 for a Remove, 2 for a re-join, and 3 for an arrival (§5.16.2 item 1) on a Commit of kind 0x01 or 0x10, and 0 on every other item.
- `sender` and `leaf_index` name a submitting leaf by its identity's identifier and its leaf index. A running context and every member reject a member item whose `sender` and `leaf_index` differ from its MLS sender leaf's identity and index.
- `genesis_hash` names the context a submission is for. A running context refuses with reason 11, and every member rejects, a submission whose `genesis_hash` differs from its context's `genesis_hash`, and a kind-0x05 submission whose inner submission's `genesis_hash` differs from it.
- `sender_seq` is a submitting leaf's next sequence number. Each leaf keeps its own sequence from 0, a leaf that replaces another starts a new sequence, and every submission consumes one number, so a dropped Commit leaves a gap as a dropped message does.
- `head_position` and `head_entry_digest` name a last chain entry its sender verified. A running context refuses with reason 11, and every member rejects, a member item whose `head_position` is at or above the item's own position, or whose `head_entry_digest` differs from the `entry_digest` at `head_position` of the chain the reader verified. A member that holds no entry at `head_position`, because that position lies below its join, checks only the first condition.
- `side` carries kind-specific fields outside MLS, and `side_hash = SHA-256(side)`. For a Commit (kind 0x01 or 0x10), `side` is `BE32(len(welcome)) ‖ welcome ‖ BE32(len(reseat_request)) ‖ reseat_request ‖ BE32(len(rejoin_proofs)) ‖ rejoin_proofs ‖ BE32(len(signatures)) ‖ signatures`: `welcome` is that Commit's RFC 9420 Welcome, empty when it adds no leaf; `reseat_request` (§5.12.3.4) is present in a re-seat Commit and empty in every other Commit; and `rejoin_proofs` is `BE32(n) ‖ n × (BE32(len(proof)) ‖ proof)`, one proof per Add in Add order in a class-2 Commit into a successor that is not a re-seat, and empty in every other Commit; and `signatures` is the encrypted vote records and signatures of `07-trust-validation-and-capabilities.md` §7.3.1.1 "Signatures beside the block", empty when the block names neither. An empty `rejoin_proofs` is zero bytes, so a non-empty one has an `n` of at least 1. Each `proof` is `BE64(leaf_index) ‖ BE64(tree_size) ‖ BE8(m) ‖ m × hash (32)`, an RFC 6962 inclusion proof that its Add's joiner's identifier is a leaf under `predecessor_root` (§5.12.3). A running context delivers that Welcome to each joiner the Commit adds (§5.16.6, "Join bundle"). A running context refuses with reason 11, and every member rejects, a Commit whose `side` takes another form, whose `welcome` is empty while it adds a leaf, whose `signatures` fail a check of `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.4, or whose `rejoin_proofs` fail to verify against `predecessor_root`. For a re-seat request (kind 0x04), `side` is that request.
- A recovered device's re-seat request (kind 0x04) carries an empty `mls` and a zero `class` and `sender_seq`, and its re-seat request in `side` carries its binding (§5.16.7). A running context refuses with reason 11 a kind-0x04 submission whose `sender` differs from its request's `identifier`, whose `leaf_index` differs from its request's `lost_leaf_index` (§5.12.3.4), whose `class` or `sender_seq` is not 0, or whose `mls` is not empty.
- A resubmission (kind 0x05) names its resubmitting member in `sender` and `leaf_index`, carries a zero `class` and `sender_seq` and an empty `mls`, and carries its inner submission whole as its `side`, so it consumes no number of its resubmitter's sequence. A running context refuses with reason 11 a kind-0x05 submission whose `sender` and `leaf_index` differ from the leaf its context link proved (§5.16.7, "Context link"), whose `class` or `sender_seq` is not 0, whose `mls` is not empty, or whose `side` is not one submission of kind 0x01, 0x02 or 0x03 from a member leaf. It checks that inner submission as a submission of its own kind from its own sender, and appends that inner submission as its item.
- A running context refuses with reason 11 a submission whose `kind`, `class`, `sender_seq`, or SHA-256(`side`) differs from its `ad`'s `kind`, `class`, `sender_seq`, or `side_hash`, or whose `class` differs from its proposals' class. Every member rejects a chain item with either fault. Kinds 0x04, 0x05 and 0x06 carry no `ad`, and for kind 0x05 a running context applies that check to its inner submission.

**Chain entry.**

```text
item_hash     = SHA-256(submission)                                  for a member item
              = SHA-256("SCP-CONTEXT-ITEM-V1:" ‖ BE8(kind) ‖ item)   for a context leaf's item
              = genesis_hash                                         at position 0
entry_digest  = SHA-256("SCP-CONTEXT-CHAIN-V2:" ‖ genesis_hash ‖ BE64(position) ‖ item_hash ‖ previous_hash)
chain_entry   = genesis_hash ‖ BE64(position) ‖ item_hash ‖ previous_hash ‖ BE32(k) ‖ k × record_sig
```

Position 0 carries a genesis record, and its `previous_hash` is `SHA-256(0x00)`. Each later entry's `previous_hash` is its predecessor's `entry_digest`, which excludes signatures, so adding a signature changes no chain. A resubmission's item is its inner submission, so its `item_hash` is that inner `submission_hash`.

**Record signature.**

```text
signer_digest = SHA-256("SCP-CONTEXT-RECORD-SIG-V1:" ‖ record_digest ‖ operator (32) ‖ host_key_id (32) ‖ key_state_head (32))
record_sig    = operator ‖ host_key_id ‖ key_state_head ‖ Sign(host key, signer_digest)     // 4,828 bytes
```

A verifier takes the host key from the event of the operator's key-event log that installs it, and a record signature whose `host_key_id` no event of that log installs does not verify. A running context signs every record singly, so one entry verifies alone as evidence. `record_digest` is an `entry_digest`, `receipt_digest`, `refusal_digest`, `address_digest`, `baseline_digest`, `move_record_digest`, a `link_digest`, a `peer_link_digest` (§5.16.7), a `node_list_digest` (`09-security-model.md` §9.6.3), or a cross-context receipt or divergence marker digest (`06-cross-context-communication.md` §6.2.4, §6.2.5). A running context signs each record it finalizes with host keys of its operators, each named in that operator's assignment in force at that record's position, which for a start, host-change or move record is the assignment "Acceptance" checks that record's signature against. A node-list record (`09-security-model.md` §9.6.3) or an address record (below) sits at no position, so the running context signs it with the host keys that the assignments it carries name, one assignment per signing operator, each that operator's current assignment (below, "Host assignment") when the running context signs, and a reader checks each carried assignment as §9.6.3 or "Address record" states. A refusal sits at no position of its own, so the running context signs it under the assignments in force at the `head_position` it binds, and a member checks it against those. A record signature verifies as log-anchored evidence for attribution and under acceptance (below) for a live record.

**Receipt and refusal.**

```text
receipt_digest = SHA-256("SCP-CONTEXT-RECEIPT-V2:" ‖ genesis_hash ‖ BE64(position) ‖ submission_hash)
refusal_digest = SHA-256("SCP-CONTEXT-REFUSAL-V2:" ‖ genesis_hash ‖ submission_hash
                         ‖ BE64(head_position) ‖ head_entry_digest ‖ BE16(reason) ‖ BE32(len(detail)) ‖ detail)
```

A running context answers each submission it appends with a receipt and each submission it refuses with a refusal, each carrying `record_sig` blocks. A member client accepts a receipt or a refusal only when its record signatures pass acceptance ("Acceptance"). It treats any other answer as no answer, so the submission is unanswered and the member resubmits it (§5.16.7, "Resubmission"; `09-security-model.md` §9.9.4). A refusal binds its chain head at refusal. A receipt for a resubmission (kind 0x05) names its inner `submission_hash`, which is that entry's `item_hash`. A refusal of a resubmission names that resubmission's own `submission_hash`, so it answers one member's resubmission. A running context answers a resubmission whose inner submission its chain already carries with that entry's receipt, and appends nothing. A re-seat request (kind 0x04) gets no receipt: its answer is the receipt of the re-seat Commit its context leaf authors (kind 0x10), which names that entry's `item_hash`. `detail` is empty in a refusal of a return, and in every other refusal except in a reason-8 refusal of a re-seat for an identity whose chain records a re-seat for its latest `RootRecovery`, where it is `BE64(request_seq)`, the `request_seq` that the identity's recorded `reseat` holds. Reason codes:

| Code | Reason |
|---|---|
| 1 | Before segment: an application message or resubmitted message from an epoch before its current segment (§5.16.2 item 11), or a Commit for an epoch that already has its Commit |
| 2 | Governance check failed |
| 4 | Unadmitted sender, including a subscriber whose signing key its running context's latest adopted state for that subscriber lists other than `Current` |
| 5 | Ceiling violation |
| 6 | Context leaf (§5.16.3) |
| 7 | KeyPackage consumed |
| 8 | Re-seat rule (§5.16.7), or a return that fails condition 1, 2 or 3 of §5.16.8 "Return" |
| 9 | Moved (§5.16.2) |
| 10 | Sequence gap |
| 11 | Malformed, including a header that differs from its `ad` or a class that differs from its proposals' class |
| 12 | Payment refused |
| 13 | Operator rule (§5.16.4) |
| 14 | Closed: a submission after its context's closing Commit that §5.10 "After a close" does not admit |
| 15 | Suite: a suite package under a suite the running context does not implement, or no later than its context's own (§5.16.8) |

**Address record.** A running context publishes, to nodes as a public record, where members reach it:

```text
address_digest = SHA-256("SCP-CONTEXT-ADDRESS-V5:" ‖ genesis_hash ‖ BE64(sequence) ‖ BE16(suite)
                         ‖ BE32(m) ‖ m × assignment_digest ‖ host_wrap_key (1,665)
                         ‖ BE32(len(route_field)) ‖ route_field)
address_record = genesis_hash ‖ BE64(sequence) ‖ BE16(suite) ‖ BE32(m) ‖ m × assignment ‖ host_wrap_key ‖ BE32(len(route_field)) ‖ route_field ‖ record_sigs
```

- A running context publishes its address record to the nodes its operators' service records list as `SCPNode` entries (`03-identity.md` §3.10.13), and a reader queries those nodes. When those service records together list no `SCPNode` entry, the running context publishes to, and a reader queries, every entry of the node list (`09-security-model.md` §9.6.3), as "The fetch" of §9.6.3 does for the node-list record.
- `suite` is the MLS ciphersuite of the context's group (`09-security-model.md` §9.5, "The suite table"). A running context publishes a new address record after a suite move. A reader refuses a record whose `suite` is an earlier row than that of a record it accepted before for the same context. A reader whose table does not list `suite` accepts the record when every other check passes, opens no link, and reports `SuiteUpdateRequired`.
- `host_wrap_key` is the leaf operator's host wrapping key. A reader refuses a record whose `host_wrap_key` has another `wrapping_key_id` than the leaf operator's assignment names.
- `route_field` is a `NodeAddress` in its `09-security-model.md` §9.5.2 encoding. Each host key that its `m` assignments name signs with `record_sig`.
- The `m` assignments stand in strictly ascending byte order of `operator`, no operator twice, as `record_sigs` stand, so one assignment set has one encoding and one `address_digest`. A reader refuses a record whose assignments stand in any other order.
- `record_sigs` is `BE32(k) ‖ k × record_sig`, at most `MAX_OPERATORS` (`09-security-model.md` §9.18.11) blocks in ascending byte order of `operator` with no operator twice, as `chain_entry` carries them. A reader refuses `k` above `MAX_OPERATORS` before it reads a signature. The node-list record of `09-security-model.md` §9.6.3 encodes its `record_sigs` the same way.
- A reader accepts an address record when every assignment verifies and is its operator's current assignment, its assignments name exactly the operators of the operator set in force at that reader's verified head, one each, every listed host key is `Current` in a host role at that reader's latest adopted state for its operator, its `record_sig` set passes acceptance, and its sequence exceeds that of a last address record that reader accepted with those same assignments, or equals it when the record has that record's `address_digest` and the (`operator`, `host_key_id`) signers of its counted record signatures strictly contain that record's.
- Among accepted records, a reader takes one whose assignments name exactly the operators of the operator set in force at that reader's verified head, one each, and are current, and among those its highest sequence. So a record that names an operator the operator set no longer lists is never selected, whatever its sequence. Of two such records at one sequence, a reader reads them in the order it accepted them and keeps the one the tie rule of `09-security-model.md` §9.10.12 keeps, so a stripped copy of a record never displaces the record it was cut from. A record that a former host key signs carries a superseded assignment and fails, whatever its sequence.
- A node keeps, per (`genesis_hash`, host key), the highest-sequence record whose every `record_sig` verifies under the host key its `host_key_id` names, which a carried assignment names too, and whose carried assignments' signatures verify under the `#active` key each assignment's operator's key state lists `Current` at its `key_state_head`, in a chain the node retains for that operator, under the tie rule and within the per-operator branch bound of `09-security-model.md` §9.10.12. That check of a record's own signatures is for availability only, and no operator's records evict another operator's (`09-security-model.md` §9.7.4.2 R9, the `scp:cad:` bullet). A reader queries several nodes and resolves every branch it collects as above.

**Acceptance.** A record is live for a member when it reaches that member before that member adopts a key state of that record signature's operator that lists its signing host key as other than `Current`. A member accepts a live record only when at least `operator_threshold` distinct operators of an operator set in force at its position sign it, and when each counted signature meets three conditions:
1. it verifies under its named host key;
2. that host key is a key that its operator's assignment in force at that record's position names (below), and it is `Current` in a host role in its operator's key state at a latest state that member has adopted for that operator;
3. its key-state head lies on its operator's validated key-event log at or after a key-state head of a last record that member accepted from that operator.

For a record that sits at no position, the operator set in force is the one at that member's verified head, and each signature's assignment is the one the record carries, which "Address record" or `09-security-model.md` §9.6.3 checks as its operator's current assignment.

A member checks every other record, except an entry that a head re-attestation that counts covers ("Head re-attestation"), as log-anchored evidence at each signature's `key_state_head` (`09-security-model.md` §9.7.1), under the assignments in force at its position: at least `operator_threshold` distinct operators of an operator set in force there sign it, each signature verifies under a host key `Current` in a host role at its `key_state_head` and named by its operator's assignment in force at that position. So a member offline across a host-key rotation accepts its backlog. Anyone holding a superseded host key together with a signing threshold can fork such a member's backlog, and that fork is provable equivocation.

Records at positions 0 and 1 and records that carry assignments follow these rules. A chain entry at position 0 carries a genesis record, its item hash is `genesis_hash`, and its previous-entry digest is `SHA-256(0x00)`. A member checks entries at positions 0 and 1 against assignments that a start record at position 1 carries: each assignment must verify under its operator's `#active` (above), and a start record must carry exactly one assignment per genesis operator. In a host-change record, its changing operator's signature is checked against an assignment that record carries, and each other operator's signature against that operator's assignment in force before that record. A move record is checked against assignments in force before it, and every later record is checked against assignments that move record carries. An operator for which a move record carries no assignment keeps its assignment in force before that record.

A member verifies a genesis record, every operator change, and every record signer against each operator's key-event log.

**Head re-attestation.** An operator rotates a host key in routine by listing its successor, signing an assignment that names that successor, and dropping the old key only after its running context has appended that assignment in a host-change record. An operator whose host key is compromised drops it in the same `KeyState` that installs its successor, as `Compromised{from: N}` (`03-identity.md` §3.10.10), and only then signs the assignment naming that successor. A compromise of a host computer's custody exposes every host key in that custody: each operator with a host key there marks it compromised in its own log and signs an assignment to a host key on a new computer, its old running context appends those assignments in a move record, and a head re-attestation of that move record lets the new computer import, because a successor generated in that same custody is exposed too. An operator whose `#active` key shared that custody first drops it as `Compromised{from: N}` in a `KeyState` that installs its successor (`03-identity.md` §3.2 Case 1; §3.10.10, `rotate_active` with `RotationReason::Compromised`), because a re-attestation signed under a `Superseded` key stays valid at heads before its drop. After an operator marks a host key compromised, it signs a new host assignment with its `#active` key, its running context appends that assignment in a host-change or move record, and at least `operator_threshold` distinct operators then each sign, with their `#active` keys, a head re-attestation of an entry at or after that record. A member keeps entries it accepted before that mark. Each signing operator's member client posts a `reattest_post`, and a collector assembles a `head_reattestation` from those posts:

```text
reattest_digest    = SHA-256("SCP-CONTEXT-HEAD-REATTEST-V1:" ‖ genesis_hash ‖ BE64(position) ‖ entry_digest (32)
                             ‖ operator (32) ‖ key_state_head (32))
reattest_post      = BE64(position) ‖ entry_digest (32) ‖ operator (32) ‖ key_state_head (32) ‖ signature (4,732)     // 4,836 bytes
head_reattestation = BE64(position) ‖ entry_digest ‖ BE32(k) ‖ k × (operator (32) ‖ key_state_head (32) ‖ signature (4,732))
```

An operator's member client signs only an `entry_digest` that its verified chain holds at `position`, or, for a move record whose record signatures are under keys its operator set's logs mark `Compromised`, the `entry_digest` of a move record whose previous-entry digest is the `entry_digest` of its verified chain's last entry, that carries its own operator's newest assignment, and whose every other assignment it accepts as its operator's current assignment ("Host assignment") and is ordered above that operator's assignment in force. It posts its `reattest_post` sealed under its join-time key with label `SCP-CONTEXT-REATTEST-SEAL-V1` at its head route (§5.16.7, "Join-time key") with a `blob_ttl` of `MAX_BLOB_TTL`. Before its previous post's `blob_ttl` ends, it signs and posts a new `reattest_post`, at its `key_state_head` at that time, sealed anew, with its own `blob_ttl` of `MAX_BLOB_TTL`, until its running context serves it a head re-attestation that counts and covers that entry, or until it signs a re-attestation of a later entry, which replaces the earlier post; a new post is a new message, not a republication of the earlier one, so the republish rule of `09-security-model.md` §9.10.2 does not apply to it. A member client whose operator drops, as `Compromised`, the `#active` key that signed one of its `reattest_post`s signs and posts, at its new `key_state_head`, a new `reattest_post` for the latest head re-attestation its running context served it, and a collector replaces that operator's entry under the later-`key_state_head` rule below. An import attempted while fewer than `operator_threshold` of those posts are live is refused (§5.16.2, "Move" step 4) and passes this check once the operators' clients have posted again. A collector, which is a running context or a running context importing at "Move" step 4, assembles a `head_reattestation` from posts that name one (`position`, `entry_digest`), one post per operator, with its `k` entries in ascending byte order of `operator`; it drops a post whose signature does not verify, and of two posts from one operator for one (`position`, `entry_digest`) it keeps the one whose `key_state_head` is later on that operator's log, or either when the two are equal, because both carry the same statement. A verifier rejects a `head_reattestation` whose entries are out of ascending byte order of `operator` or name one operator twice. It also rejects one with more than `MAX_OPERATORS` entries. It drops each entry whose signature does not verify as log-anchored evidence under the `#active` key its operator's log lists `Current` at that entry's `key_state_head`, or whose key its operator's log marks `Compromised` outside the verifier's own first-seen record (`09-security-model.md` §9.7.1). A head re-attestation counts when the remaining entries name at least `operator_threshold` distinct operators of the operator set in force at its entry. A joiner accepts a chain prefix through a baseline (§5.16.6). A running context in `Import` mode, and a member checking a backlog, accept every entry at or below the position of a head re-attestation that counts, when that entry's previous-entry digests link it to the re-attested entry. They check under attribution only the entries after that position, and never re-check old entries' signatures against a key's current status. A running context collects its operators' re-attestation signatures from its head route, stores each head re-attestation that counts with its chain, serves it beside the entries it covers to a member that fetches its backlog, and carries the latest one in its move export.

**Attribution.** A record attributes an act to an operator when that operator's record signature verifies under a host key that its key-event log lists `Current` in a host role at its named key-state head (`09-security-model.md` §9.7.1, log-anchored class). A later rotation or retirement of that key leaves that attribution in place. Outside a member's own first-seen record (`09-security-model.md` §9.7.1, log-anchored class), a record signature under a host key that its operator's log marks `Compromised` attributes nothing to that operator, so a holder of a stolen host key frames no operator. That signature still counts toward re-founding (§5.16.7, "Re-founding"). Two entries at one position with different entry digests, each carrying record signatures of at least `operator_threshold` distinct operators, prove the equivocation of each operator that signed both. A receipt naming position p and submission hash h, together with a chain entry at p whose item hash differs from h, each carrying record signatures of at least `operator_threshold` distinct operators, prove a drop by each operator that signed both, when h is SHA-256 of a member submission of kind 0x01, 0x02, or 0x03 that the proof carries. In an equivocation proof and in a drop proof, each counted signature's host key is named by the assignment for that signature's operator and host key that the proof carries, one per (operator, host key) pair, made for that context's `genesis_hash` and verifying under that operator's `#active` key (`09-security-model.md` §9.9.3). A verifier checks either proof from its bytes and its signers' key-event logs alone (`09-security-model.md` §9.9.3). A threshold over host keys held on one computer proves that each signing operator enrolled a host key there; it does not prove that several parties agreed to each record. Founding evidence (`09-security-model.md` §9.9.3, tag 0x04) proves the misconduct of each operator that signed its baseline: a baseline at position 2, or a baseline whose `operator_set` lists a non-member, that at least `operator_threshold` operators signed and that its genesis record contradicts. A verifier checks it from its bytes and key-event logs alone. Whether a proof starts re-founding is §5.16.7 "Re-founding"'s rule, which counts only a proof whose every record at least `operator_threshold` operators signed.

### 5.16.6 Genesis Record

A genesis record founds a context. Its operators sign it before a running context starts, and it sits at chain position 0.

```text
operator_set   = BE32(operator_threshold) ‖ BE32(n) ‖ n × operator (32) ‖ leaf_operator (32)
genesis_rest   = params_hash (32)
                 ‖ n × (key_state_head (32) ‖ BE8(len(role)) ‖ role)
                 ‖ creator (32)
                 ‖ pair_digest (32)
                 ‖ BE8(has_predecessor) ‖ [predecessor (136)]
                 ‖ BE64(created_at_secs)
                 ‖ nonce (32)
set_digest     = SHA-256("SCP-CONTEXT-OPERATOR-SET-V1:" ‖ operator_set)                  (§5.16.4)
rest_digest    = SHA-256("SCP-CONTEXT-GENESIS-REST-V1:" ‖ genesis_rest)
genesis_hash   = SHA-256("SCP-CONTEXT-GENESIS-V2:" ‖ set_digest ‖ rest_digest)
context_id     = "ctx-" ‖ lowercase_hex(SHA-256("SCP-CONTEXT-ID-V1:" ‖ genesis_hash))
genesis_record = operator_set ‖ genesis_rest ‖ n × signature (4,732) ‖ [key_state_head (32) ‖ consent (4,732)]
```

| Field | Content |
|---|---|
| `operator_threshold` | Record signatures a record needs (§5.16.5), from 1 to `n`. |
| `n`, `operator` | Each operator's identifier in `operator_set`, in ascending byte order with no identifier repeated. `n` is 1 to `MAX_OPERATORS` (8). |
| `leaf_operator` | One of `n` operators, whose host key attests a context leaf (§5.16.3). |
| `params_hash` | SHA-256(`c`), where `c` is the RFC 8785 form of a context's legible genesis `ContextParams` that §5.12.3.5 fixes. Genesis `ContextParams` carry no `genesis_hash` and no `context_id`. |
| `key_state_head`, `role` | In `genesis_rest`, the i-th pair belongs to the i-th operator of `operator_set`: that operator's key-state head at signing, and its role, a 1-to-64-byte UTF-8 role name of the genesis `ContextParams` `roles`. The `BE8` length prefix separates each role from the next key-state head. |
| `creator` | One of `n` operators, the creator and first `admin` (§5.5.1), whose role is `admin`. |
| `pair_digest` | For a standing pair (§5.12.6), `SHA-256("SCP-STANDING-PAIR-V1:" ‖ id_lo ‖ id_hi)` over both members' identifiers in ascending byte order; otherwise 32 zero bytes. |
| `has_predecessor`, `predecessor` | `has_predecessor` is 1 when a genesis record re-founds an older context, and `predecessor` follows it; `has_predecessor` is 0 otherwise, and `predecessor` is absent. `predecessor` is `old_genesis_hash (32) ‖ BE64(last_position) ‖ last_entry_digest (32) ‖ evidence_hash (32) ‖ carried_root (32)`: an old context's genesis hash, a last position and entry digest that a re-founder verified, a hash of evidence (§5.16.5, "Attribution") that justifies re-founding, and an RFC 6962 root over that old chain's item hashes from position 0 to `last_position`. |
| `created_at_secs` | Unix seconds at which operators built a genesis record. |
| `nonce` | 32 bytes the creator draws from a CSPRNG for each genesis record. No published record other than founding evidence (`09-security-model.md` §9.9.3, tag `0x04`) carries `genesis_rest`; a published context misconduct attestation (`07-trust-validation-and-capabilities.md` §7.4.2) that carries founding evidence discloses that context's `genesis_rest`. For a context whose founding evidence no one has published, `rest_digest` therefore discloses no field of `genesis_rest` to a party that searches over that field's possible values. |
| `signature` | One per operator, in operator order: a signature over `genesis_hash` by that operator's `#active` key at its `key_state_head`. |
| `key_state_head`, `consent` | Present only for a standing pair whose operators do not include `id_lo` (below). |

- **Who signs.** Every operator a genesis record lists signs it, because naming an identity as an operator needs that identity's act. Until `00-open-questions.md` "Creation API for a multi-operator genesis" is settled, no `create_context` call founds a context whose genesis record names more than one operator, because the exchange that gathers their signatures is undefined. A verifier checks each signature as log-anchored evidence (`09-security-model.md` §9.7.1): under a key that operator's key-event log lists `Current` in an `#active` role at a position its `key_state_head` names.
- **Strict parsing.** A reader parses `operator_set`, then `genesis_rest` with `n` from `operator_set`, then `n` signatures, then, when present, the 4,764-byte consent tail. It rejects an `operator_set` whose `n` lies outside 1 to 8 before it reads `genesis_rest` or any signature, and it sizes no allocation from `n` before that check. It rejects a `has_predecessor` other than 0 or 1. It accepts bytes after a genesis record's last signature only when `pair_digest` is not zero, `n` is 1 and those bytes are exactly 4,764, because a pair record with two operators names both `id_lo` and `id_hi` and so carries no consent tail ("Standing pair"). It rejects every other record that has bytes after its last signature.
- **No host key.** A genesis record names no host key, because a host key carries no per-context scope (§5.16.5).
- **Context identifier.** A genesis hash determines a context's identifier, so two genesis records never share an identifier.
- **Public commitment.** A party that holds `operator_set` and `rest_digest` recomputes `genesis_hash`. When that `genesis_hash` equals one the party authenticated separately, `operator_set` is that context's genesis operator set, and the party then runs check 3's operator-set checks on it ("Checks before joining", below): operators in ascending byte order with no repeat, `n` from 1 to 8, `operator_threshold` from 1 to `n`, and `leaf_operator` among the operators. The party learns nothing about `genesis_rest`, and it cannot verify the operators' genesis signatures, because each signature verifies at a `key_state_head` that `genesis_rest` holds. No published record other than founding evidence carries `genesis_rest`; a published context misconduct attestation that carries founding evidence discloses that context's `genesis_rest` (the `nonce` row).
- **Standing pair.** When `pair_digest` is not zero, a party that holds both identifiers of the pair checks the record's consent tail: it rejects a record whose operators include `id_lo` and that carries a consent tail, and it rejects a record whose operators do not include `id_lo` and that does not end with `key_state_head (32) ‖ consent (4,732)`. Here `consent` is `id_lo`'s `#active` signature over `SHA-256("SCP-STANDING-CONSENT-V1:" ‖ genesis_hash ‖ id_lo (32) ‖ key_state_head (32))`, verified as log-anchored evidence. Every operator of a pair's genesis is `id_lo` or `id_hi`. Each party accepts a first valid genesis for its pair that it joins.

**Join bundle.** After it finalizes a joiner's Add at position `p_add`, a running context delivers to that joiner its genesis record, its latest address record with its assignments, that Add's chain entry and item, whose `side` carries the Welcome that adds the joiner (§5.16.5, "Submission"), a baseline record, its join-time key sealed to that joiner (§5.16.7, "Join-time key"), and, when `p_add` exceeds 2, every founding confirmation (§5.16.7, "Founding confirmation") it holds, as `BE32(c) ‖ c × founding_confirmation` in ascending byte order of operators. Every join bundle, a re-seat's and a reset's included, also carries the `ContextStateSnapshot` its running context stored beside the latest `Checkpoint` leaf at or before `p_add` (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 3), and that leaf and every leaf after it through `p_add`, each with an RFC 6962 inclusion proof against the Merkle root of the Welcome's `scp_event_log_head` body. When no `Checkpoint` leaf lies at or before `p_add`, it carries no snapshot and every leaf from sequence 0 with such proofs. In a broadcast context's authors group it also carries the full `read_bans` set whose Merkle root and count that snapshot holds (`07-trust-validation-and-capabilities.md` §7.3.1.1). The member adopts that snapshot under §5.3.2 item 7 and `07-trust-validation-and-capabilities.md` §7.3.1.1, "The members a Commit adds", and a member whose bundle lacks the snapshot or a leaf this sentence names grants no right in the context (ADR-066 decision 7). The joiner computes, from that snapshot and those leaves, the governance state in force at `p_add`. It rejects the bundle when any of the baseline's `governance_state`, `governance_policy`, `capability_ceiling`, `economic_policy`, `key_positions` and `open_proposals` differs from the value it computed. For `key_positions` it compares the set of identifiers present and, for each, the six fields a `KeyPositionRecorded` leaf records (`identifier`, `heads`, `contested_since`, `presented`, `pending_since` and `staged_by`); it takes `recovered_at` and `reseat` from the baseline, which the committed `0xFF02` extension's `key_positions_hash` binds (§5.13.3 rule 17), because a re-seat Commit appends no leaf that records `reseat`. It installs the baseline's fields, and from its computation installs only `member_since`, `change_seq`, `reset_counter_floor`, the executed-proposal set, `recorded_proposals` and `read_bans`, which the baseline does not carry. A baseline record carries a context's state in force at `p_add` as nine fields, in this order: `genesis_record`, `governance_state`, `governance_policy`, `capability_ceiling`, `economic_policy`, `key_positions`, `open_proposals`, `host_assignments`, and `operator_set`. `genesis_record` is its raw bytes, `host_assignments` is `BE32(m) ‖ m × assignment` in ascending byte order of operators, `operator_set` is `BE32(operator_threshold) ‖ BE32(n) ‖ n × operator ‖ leaf_operator`, and every other field is its RFC 8785 form, which §5.13.3 hashes for each field that `0xFF02` commits. Its operators sign it as a record:

```text
baseline_body   = BE64(p_add) ‖ entry_digest(p_add) ‖ BE32(9) ‖ 9 × (BE32(len(f)) ‖ f)
baseline_digest = SHA-256("SCP-CONTEXT-BASELINE-V2:" ‖ genesis_hash ‖ BE64(p_add) ‖ entry_digest(p_add)
                          ‖ BE32(9) ‖ 9 × SHA-256(f))
```

Each baseline field holds its value in force after the Commit at `p_add` applies its leaves. For a field that the Welcome's group context hashes, that is the value the hash covers, because rule 11 recomputes each hash from the state the Commit's leaves produce. `open_proposals` holds the proposals pending at that point. No verdict reads it (§5.9.1, "Receive path"), and a joiner's governance engine accepts each of its entries only under the checks of §5.9.1 "Receive path", as it accepts a proposal message.

**Checks before joining.** A prospective member reads a context's genesis `ContextParams` and operator set before it joins. Before it installs anything from a Welcome, a joiner checks that:
1. the bundle's `context_params` bytes `c` pass §5.12.3.5's acceptance rule, and SHA-256(`c`) equals `params_hash`;
2. the `genesis_hash` its genesis record determines equals a `genesis_hash` that its Welcome's group context commits; its Welcome's group ID equals SHA-256("SCP-MLS-GROUP-ID-V1:" ‖ that `genesis_hash` ‖ the `context_metadata_key` of the `ContextParams` check 1 verified) when the group context's `epoch_base` is 0, and the V2 form of §5.16.8 over the Welcome's ciphersuite and that `epoch_base` otherwise; and its Welcome's ciphersuite is the `suite` of the address record it holds and is not retired (`13-versioning-and-protocol-evolution.md` §13.8.2);
3. operators appear in ascending order with no repeat, `n` lies between 1 and 8, `operator_threshold` lies between 1 and `n`, and `leaf_operator` and `creator` are among them; each role is 1 to 64 bytes and names a built-in role of the context's mode (§5.5.1) or a role of the genesis `c`'s `roles`, and `creator`'s role is `admin`; under `SingleAdmin`, `admin_did` is `creator`; under `Threshold`, the policy names 1 to 64 signers (§5.13.3 "Governance policy"), every signer is an operator whose role grants `GovernanceVote`, and `threshold` lies from 1 to the number of signers;
4. every operator's signature verifies as log-anchored evidence, and a standing pair's genesis meets its validity rule (above);
5. its Welcome is the `welcome` of its Add item's `side`, that Welcome's group identifier and epoch match its Add's Commit, and that Add's chain entry passes acceptance (§5.16.5) under its baseline's operator set and host assignments;
6. its baseline's `record_sig` set passes acceptance, it verifies every baseline host assignment's `#active` signature itself, each baseline field that its Welcome's group context hashes matches that hash, and `SHA-256("SCP-CONTEXT-OPERATOR-SET-V2:" ‖ operator_set ‖ host_assignments' digests)` equals `operator_set_hash`, the digests being `BE32(m) ‖ m × assignment_digest` over `host_assignments` in its order (§5.16.4); it also checks that `host_assignments` holds exactly one assignment per operator in `operator_set`, that every identity in `operator_set` is a member in `governance_state`, and that its group context's `creator_did` equals `creator` and its `creation_timestamp_secs` equals `created_at_secs`;
7. a leaf at its group's `context_leaf_index` carries a `0xFF03` attestation by a host key whose `key_id` its group context names as `context_leaf_key`, which is `Current` in its leaf operator's host role and named by that leaf operator's current host assignment;
8. SHA-256 of its join-time key, prefixed as §5.16.7 defines, equals `join_key_hash`;
9. when `p_add` is 2: its identity is a genesis operator; its Welcome's epoch is 1; its Add's chain entry carries an item of kind 0x10; the tree holds exactly its context leaf, at index 0, and one leaf per genesis operator, each bound by its `0xFF03` attestation to that operator and current at that operator's founding key position; every baseline field equals the value "Founding region" gives for position 2; and its Welcome's `0xFF02` extension equals the one "Founding region" gives, except `join_key_hash` and `context_leaf_key`, which checks 7 and 8 decide;
10. when `p_add` exceeds 2: it obtains the leaves at sequences 0 to F − 1, each with an RFC 6962 inclusion proof against the Merkle root that its Welcome's `scp_event_log_head` body names (§5.13.3 rule 14), and each equals the leaf "Founding region" derives; when its identity is a genesis operator, those leaves hold a `MemberJoined` for it; and it holds founding confirmations (§5.16.7, "Founding confirmation"), from its join bundle or its head route, from at least `operator_threshold` distinct genesis operators, all naming one `entry_digest_2`, each verifying as log-anchored evidence under a key its operator's log does not mark `Compromised`;
11. no close notice at its head route (§5.16.7, "Close notice") carries a chain entry of its context at a position below `p_add` whose record signatures, from at least `operator_threshold` distinct operators of its baseline's `operator_set`, each verify under a host key that the notice's assignment for that operator names and that is `Current` in a host role at its `key_state_head`, whose `item_hash` is the item hash of the notice's item, whose item is of kind 0x10, and whose item's governance leaf block, decrypted under the notice's key (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Encryption"), decodes canonically under every size bound of §7.3.1.1's block grammar, its zero padding included, and holds leaves of exactly one of two shapes: one `ContextExpired` leaf, as "With a TTL close" fixes it, or the leaves of a `CloseContext` execution, as "With a proposal" fixes them.

A joiner that fails any check installs nothing.

A member that already holds a group of its Welcome's `genesis_hash` installs that Welcome only as §5.16.8 states for an opening item or a return, or when the Welcome answers a re-seat request or a reset request that member signed, has installed no Welcome for, and has signed no later request after, and only when the Welcome's epoch is later than the epoch of the group state it holds: the Add item whose `side` carries the Welcome is a re-seat Commit whose `reseat_request` is that member's (§5.16.7, "Re-seat"), or a Commit whose governance block carries that member's `ResetRequest` (`23-sync-and-offline-strategy.md` §23.5.2). Otherwise it rejects the Welcome and keeps its state.

A genesis operator that passes check 9 posts its founding confirmation, and one that fails check 9 posts founding evidence (`09-security-model.md` §9.9.3, tag 0x04), each sealed under its join-time key at its context's head route (§5.16.7), the evidence with label `SCP-CONTEXT-EVIDENCE-SEAL-V1`. A member that finds, after it has installed, a close notice that meets check 11's conditions stops submitting, raises a local `CloseNoticeAfterInstall` notification, and keeps its keys; it deletes nothing. Members that hold the notice's position hold both entries for it, and tag 0x01 settles the fork (`09-security-model.md` §9.9.3).

**Founding region.** Positions 0 to 2 of every chain and the event-log leaves at sequences 0 to F − 1 have one shape, which the genesis record, its `ContextParams`, the start record, and each genesis operator's key-event log up to its genesis `key_state_head` fix:
- Position 0 holds the genesis record, and position 1 the start record (§5.16.5). Position 2 holds the founding Commit, its context's first Commit. Its context leaf authors that Commit, which creates epoch 1 and Adds one leaf per genesis operator in ascending order.
- Before any Commit, a running context appends `ContextCreated [genesis_hash]` at sequence 0, then one `OutletRegistered [header]` per outlet of the genesis `ContextParams`, in ascending `outlet_id` order. The founding Commit carries `MemberJoined [O, role]` for each genesis operator O, in ascending order, with the role `genesis_rest` gives O. F is 1 plus the number of genesis outlets plus `n`.
- Every one of those F leaves carries `timestamp` `created_at_secs`, `signing_key_id` `"#ctx"`, 32 zero bytes as `key_state_head` and 32 zero bytes as `signature_digest`. Its `prev_hash` is the preceding leaf's hash, or 32 zero bytes at sequence 0. Its `actor_did` is `creator` for a leaf before the founding Commit, and O for O's `MemberJoined`.
- The baseline fields in force at position 2 are: `genesis_record`, the genesis record; `governance_state`, the genesis operators as members with their genesis roles and the role definitions of the genesis `c`'s `roles`, the voters, the genesis `c`'s `outlet_registration_policy`, `outlets`, `pseudonym_rotation`, `memory_scope` and `node_list`, `ttl_deadline`, a number equal to `created_at_secs` plus `ttl`, or `null`, and an empty `ucan_revocations`, in §5.13.3's form; `governance_policy`, `capability_ceiling` and `economic_policy`, the genesis values; `key_positions`, for each genesis operator O, one position whose `heads` is the one pair of the event whose digest is O's genesis `key_state_head`, whose `recovered_at` is `[1, seq, digest]` of the latest `RootRecovery` on O's chain at or below that event or `null` when there is none, whose `reseat` is `null`, and whose other fields are `null` or empty, and no other position; `open_proposals`, `[]`; `host_assignments`, the start record's assignments; and `operator_set`, the genesis operators, `operator_threshold` and `leaf_operator`.
- The epoch-1 `0xFF02` extension is the one §5.13.3 gives for that state, with `context_leaf_index` 0, `binding_epoch` 0, `governance_epoch` 0, `governance_actor` `null`, `context_update_run` 0, and `log_head_hash` computed from the F leaves; its `join_key_hash` and `context_leaf_key` are the ones its running context drew and attested, which checks 7 and 8 decide.
- No member and no running context prunes a leaf at a sequence below F.

Every genesis operator checks this region under check 9 before it becomes a member, and from position 3 each verifies every Commit. Every later joiner re-derives the region's leaves and counts founding confirmations under check 10.

### 5.16.7 Member Client

A member client is a member's SDK side of a context. A member client is a client of its context's running context, never a copy of that context.

**What it keeps.** A member client keeps:
- its own leaf's MLS group state;
- a verified copy of its context's chain from its join onward, with that context's genesis record and its join baseline (§5.16.6);
- the state it derives from that chain: its context's governance state (`07-trust-validation-and-capabilities.md` §7.3.1.1), its commit-ordered event log, pruned as `17-persistence-and-storage.md` §17.3 allows, its binding epochs (`09-security-model.md` §9.16.10), its key positions (§5.13.3, "Key positions"), and its per-sender receive floors (`09-security-model.md` §9.16.1);
- its context's operator set and host assignments, as its baseline and its verified chain carry them;
- its sender keys and other members' sender keys (`09-security-model.md` §9.16);
- its context's join-time key (below);
- submissions it has not yet seen finalized.

A member client exports no context state and imports none.

**Context link.** A member client submits to its running context directly over a context link: an encrypted connection that runs end to end between that member client and its running context. A node carries only ciphertext of a context link, and no DNS name and no CA certificate authenticates either end. A link runs a three-message handshake:
1. A member sends `Hello = BE8(version) ‖ BE16(suite) ‖ genesis_hash ‖ ek_m (1,665) ‖ nonce_m (32) ‖ BE8(mode)`, where `version` is 1, `suite` is the suite the context's latest address record names (§5.16.5), or the one a member that was offline during a suite move still holds (§5.16.8), `ek_m` is the public key of a keypair of that suite's KEM (`09-security-model.md` §9.5, "The suite table"), MLKEM1024-P384 on row 1, that the member generates for this link alone, and `mode` is 0x01 for a member, 0x02 for re-seat, 0x03 for a broadcast subscriber, 0x04 for a peer context (below, "Peer link"), and 0x05 for a member that a suite move left without a leaf (§5.16.8).
2. A running context checks `ek_m` and runs `Encaps(ek_m)` of the KEM of `09-security-model.md` §9.5, the KEM itself and not HPKE. It gets a 32-byte shared secret `ss` and the encapsulated key `ct_c`, and sends `Accept = ct_c (1,665) ‖ nonce_c (32) ‖ BE32(k) ‖ k × record_sig`, whose record signatures sign `link_digest = SHA-256("SCP-CONTEXT-CONN-V1:" ‖ genesis_hash ‖ SHA-256(Hello ‖ ct_c ‖ nonce_c))`, and a member checks them under acceptance (§5.16.5) against its operators' current host assignments.
3. In member mode, a member sends `Prove = BE32(leaf_index) ‖ SignWithLabel(leaf signature key, "SCP context link", SHA-256(Hello ‖ Accept ‖ BE32(leaf_index)))`. That labelled signing function is RFC 9420 §5.1.2's, so its signature never parses as MLS content. A running context accepts that leaf only when it is in its current tree, or in the last tree of the group before a suite move for the catch-up §5.16.8 allows, and is not its context leaf. In re-seat mode, a device sends `Prove = identifier (32) ‖ Sign(k, SHA-256("SCP-CONTEXT-CONN-RESEAT-V1:" ‖ genesis_hash ‖ identifier ‖ SHA-256(Hello ‖ Accept)))`. Here `k` is a key that meets `09-security-model.md` §9.7.1's leaf-key rule, is not in a host role, and was installed at or above that identifier's latest `RootRecovery`, and a running context verifies that signature under attestation class against that identifier's key state. On that link a running context accepts only one kind 0x04 submission, whose re-seat request names that same `identifier`. In subscriber mode, a subscriber sends `Prove = subscriber (32) ‖ Sign(#active, SHA-256("SCP-CONTEXT-CONN-SUBSCRIBER-V1:" ‖ genesis_hash ‖ subscriber ‖ SHA-256(Hello ‖ Accept)))`, which a running context verifies under attestation class and accepts only for an admitted subscriber; which party admits a subscriber is open (`00-open-questions.md`, "Who admits a broadcast subscriber"). In peer mode, a peer running context sends `Prove = peer_genesis_hash (32) ‖ BE32(k) ‖ k × record_sig ‖ peer_set`, whose record signatures sign `peer_link_digest = SHA-256("SCP-CONTEXT-CONN-PEER-V1:" ‖ genesis_hash ‖ peer_genesis_hash ‖ SHA-256(Hello ‖ Accept))`. In peer mode, `Accept` also ends with `peer_set`. `peer_set = BE32(len(operator_set)) ‖ operator_set ‖ BE32(len(address_record)) ‖ address_record` carries its sender's operator set, `operator_set = BE32(operator_threshold) ‖ BE32(n) ‖ n × operator (32) ‖ leaf_operator (32)` in §5.16.4's order, and its latest address record (§5.16.5).
4. The initiator, a member or in peer mode a running context, checks `ct_c` and recovers `ss` with the KEM's `Decaps` and its private key. `k_mc` is the first 32 bytes of the derived output and `k_cm` the last 32. Both ends derive `k_mc ‖ k_cm = HKDF-SHA384(salt = SHA-256(Hello ‖ Accept ‖ Prove), ikm = ss, info = "SCP-CONTEXT-LINK-V1", 64)`.
5. Each frame is AES-256-GCM under its direction's key with a 96-bit per-direction counter as its nonce. A link closes before either counter wraps, the initiator deletes its private key, and both ends delete `ss`, after step 4.

After its handshake, a link carries frames:

```text
frame = BE32(len) ‖ AES-256-GCM(k_dir, nonce = counter_dir, aad = BE32(len), BE8(type) ‖ body)
```

`len` counts bytes of AES-256-GCM output, tag included. Frame types and bodies:

| Type | Direction | Body |
|---|---|---|
| 0x01 Submit | member to context | `submission` (§5.16.5) |
| 0x02 Receipt | context to member | `BE64(position) ‖ submission_hash ‖ BE32(k) ‖ k × record_sig` |
| 0x03 Refusal | context to member | `submission_hash ‖ BE64(head_position) ‖ head_entry_digest ‖ BE16(reason) ‖ BE32(len(detail)) ‖ detail ‖ BE32(k) ‖ k × record_sig` |
| 0x04 Entry | context to member | `chain_entry ‖ BE32(len(item)) ‖ item` |
| 0x05 CatchUp | member to context | `BE64(from_position) ‖ BE32(max_count)` |
| 0x06 Baseline | context to member | `baseline_body ‖ BE32(k) ‖ k × record_sig` |
| 0x07 Reattestation | context to member | `head_reattestation` (§5.16.5, "Head re-attestation") |
| 0x0A Ping | either | `nonce (32)` |
| 0x0B Pong | either | `nonce (32)`, echoing a Ping's nonce |
| 0x0C Close | either | `BE16(reason)`, a refusal reason code (§5.16.5), or 0 when none applies |
| 0x0D SagaPhase | context to context, on a peer link only | `chain_entry ‖ BE32(len(item)) ‖ item`, whose item is a phase record (§5.16.3) |

A receiver closes a link on a frame of any other type, on a frame of a type its link's mode does not carry, on a body of any other length or layout, and on a frame that fails decryption. A peer link carries only frames 0x0A to 0x0D, and no other link carries frame 0x0D. A running context sends frame 0x07 only on a member link, before the first Entry frame whose entry it covers.

**Peer link.** Two running contexts open a peer link to carry a cross-context saga (`06-cross-context-communication.md` §6.2.4). The initiating running context sends `Hello` in peer mode to its peer's route.
- The outlet interface that each context's governance establishes (`06-cross-context-communication.md` §6.2.0.1) records its peer's `set_digest` (§5.16.4). Each end computes `set_digest` over the `operator_set` its peer's `peer_set` carries and closes the link when it differs from the recorded one, so a removed operator cannot present an older operator set. An operator change re-establishes each of its context's outlet interfaces by governance.
- Each end checks the other's record signatures, `Accept`'s over `link_digest` and `Prove`'s over `peer_link_digest`, as a reader checks an address record's (§5.16.5, "Address record"), against that operator set and the host assignments the carried address record names, after it checks that address record the same way.
- A running context accepts a peer link only from a context whose `context_id`, computed from `peer_genesis_hash` (§5.16.6), an established outlet interface in its own governance state names as its other side (`06-cross-context-communication.md` §6.2.0.1).
- A receiving running context acts on a SagaPhase frame only when its `chain_entry`'s genesis hash is its peer's, its record signatures pass that same check over its `entry_digest`, its `item_hash` is `SHA-256("SCP-CONTEXT-ITEM-V1:" ‖ 0x11 ‖ item)`, its item is a phase record whose `from_genesis_hash` and `to_genesis_hash` name its peer and itself and whose position is `from_position` + 1 with `previous_hash` equal to `from_entry_digest`, and its `previous_phase_digest` is the `phase_digest` of the last phase record of that saga it holds. It appends its own answering phase record to its own chain before it sends it.
- Each end also resolves its peer's address records from nodes as §5.16.5 "Address record" states, and closes the link when the carried address record is not the one that resolution selects.

A link survives neither a host-key rotation nor a move: a member reconnects and runs its handshake again against a new address record.

**What it submits.** A member client submits Commits, application messages, governance proposals and votes, re-seat requests, and resubmissions, each in its submission form (§5.16.5, "Submission").

**Sender keys.** A member's client seals each sender key it generates, unasked, to its context leaf: `HPKE Base(pk = context leaf's 0xFF01 key, info = "SCP-CONTEXT-SENDER-KEY-V1:" ‖ genesis_hash ‖ sender ‖ BE64(sender_key_epoch) ‖ BE32(context_leaf_index))`, sent as an MLS application message addressed to its context leaf. It applies no block-list check to that message. A client reseals after every context-leaf replacement.

**What it verifies.** For each chain entry at position p, a member client checks:
1. its previous-entry digest equals its own verified entry digest at p − 1, and its genesis hash matches;
2. its record signatures pass acceptance (§5.16.5);
3. its item hash matches an item it received;
4. its item is valid at p: a member item's `ad` names a head at or below p − 1 on its chain; its `genesis_hash` is its context's; its `sender` and `leaf_index` match its MLS sender leaf; its sender is admitted and its `sender_seq` is that leaf's next; its outside fields equal its `ad`; a Commit's class equals its proposals' class; a Commit meets per-epoch and class rules and `09-security-model.md` §9.7.1; only a context leaf's Commit changes a reserved field (§5.16.3); an application message's epoch lies in a segment current at p (§5.16.2 item 11), which a member that joined by Welcome judges only for an epoch at or after the epoch its Welcome installed: it holds no secret for an earlier epoch, reads no item under one, and fails no item on this clause for an earlier epoch; and no item follows a closing Commit except those §5.10 "After a close" admits;
5. every state change its item makes follows from governance state at p − 1 (§5.9). A Commit that a context leaf authors takes one of eight forms, and a member rejects every other (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6 names each form's class):
   - the founding Commit at position 2 (§5.16.6, "Founding region"), whose epoch no member holds, so each genesis operator checks it under §5.16.6 check 9 and every later joiner checks its leaves and its confirmations under check 10;
   - an executing Commit, whose proposal and votes pass §7.3.1.1 steps 1.3 to 1.5 against governance state at p − 1;
   - a consequence Commit, whose rule, subject and action the member re-derives from genesis `ContextParams` and governance state at p − 1;
   - a TTL-close Commit, at a position where governance state at p − 1 holds a TTL deadline and records no close (§5.10);
   - an Update of its own leaf alone, with an empty block, whose sending epoch's `context_update_run` is 0, or is 1 with a move record or a host-change record in its chain after the Commit that set it to 1 (§5.16.3, "Replacement"; §5.13.3, "Context update run");
   - a re-seat Commit, whose `side` carries a re-seat request that "Re-seat" admits, with an empty block;
   - the ReInit Commit of a suite move, and a return Commit, each as §5.16.8 admits it.

   An opening item (kind 0x12) is valid only at the position after a ReInit Commit, under the checks of §5.16.8.

   A member rejects a member's Commit that carries a `GovernanceActionExecuted` leaf.

On a failure of check 1, 2, or 3, a member client requests that entry again. A failure of check 4 or 5 on an entry that passed check 2 is its own observation of an invalid item.

**What it never finalizes.** A member client decides no order, admits no member, and executes no governance action. It merges a Commit, its own included, only when it verifies a chain entry that carries that Commit, and never earlier.

**Offline.** A member client that cannot reach its running context queues its submissions. On reconnecting it catches up on its chain first, re-encrypts each queued application message at its current epoch with a fresh head, and rebuilds each queued Commit from its intent after re-checking governance at its new head.

**Restart.** A member client that restarts loads what it keeps ("What it keeps"). Before it verifies a chain entry or submits anything, it checks the state it loads against the `0xFF02` extension of the group state it loads, under §5.13.3 rules 1 to 10, 12 to 15 and 17. A member client whose loaded state fails a check discards that state. It, and a member client that lost its state, is re-seated ("Re-seat") when `09-security-model.md` §9.7.1's re-seat trigger holds for its identity, and otherwise returns as "Re-seat" states for a member whose device lost its state: by another device's own-device Commit, by a reset under `23-sync-and-offline-strategy.md` §23.5.1 trigger 4, or by a re-seat after a `RootRecovery`. It replays no chain from its join baseline, because it deleted every epoch secret of each earlier segment at that segment's next Remove (§5.16.2 item 11), and it adopts no checkpoint snapshot. After it catches up, and before it submits anything, it advances its `send_sequence` past the highest `sender_seq` of its own items on its chain, and, in its current epoch, its MLS send generation past the highest generation of its own items in that epoch.

**Re-seat.** A member whose device lost its state is re-seated in one of two ways: another member submits a re-seat Commit carrying a signed re-seat request, or a recovered device opens a re-seat link, submits that request as kind 0x04, and its running context authors a re-seat Commit (kind 0x10) carrying that request in its `side` and delivers a Welcome over that link. A re-seat request binds its context, a lost leaf, its identity's latest `RootRecovery`, and a new KeyPackage:

```text
reseat_digest = SHA-256("SCP-CONTEXT-RESEAT-V1:" ‖ genesis_hash ‖ identifier (32) ‖ BE32(lost_leaf_index)
                        ‖ BE64(anchor_seq) ‖ anchor_digest (32) ‖ BE64(request_seq) ‖ key_package_hash (32))
```

`anchor_seq` and `anchor_digest` name that identity's latest `RootRecovery`, `request_seq` numbers the requests that identity signs for that `RootRecovery` from 0, and `key_package_hash` is SHA-256 of its new KeyPackage's bytes. A key that meets `09-security-model.md` §9.7.1's leaf-key rule, is not in a host role, and was installed at or above that `RootRecovery` signs `reseat_digest`. A running context and every member check that signature against one key position, that identity's recorded key position at that Commit's sending epoch: under a key the leaf-key rule admits there and installed at or above that `RootRecovery`. Neither reads a key-event log resolution for it, so a running context appends no re-seat that an honest member rejects. A re-seat Commit removes that lost leaf and adds a leaf for that new KeyPackage, with class 2. A re-seat Commit carries no `KeyHistoryAdvance` (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6, "With a re-seat"). A running context executes a re-seat only when, on that identity's recorded key position at that Commit's sending epoch:
1. `09-security-model.md` §9.7.1's re-seat trigger holds;
2. the request's `request_seq` is at most 2^53 − 1 (§5.13.3, "Key positions"), and that position's `reseat` (`09-security-model.md` §9.7.1, "A newer request supersedes") is null, or records a lower `request_seq` for that `RootRecovery`, with `open` true and `count` below `MAX_RESEATS_PER_RECOVERY`;
3. a new leaf passes `09-security-model.md` §9.7.1 checks 1–13 and is current at that identity's recorded position after that Commit;
4. that lost leaf belongs to that identity, so that identity holds at most `MAX_LEAVES_PER_IDENTITY` leaves after that Commit, and, when that position's `reseat` records a non-null `leaf_index`, it is the leaf at that index (`09-security-model.md` §9.7.1, "A newer request supersedes");
5. that KeyPackage reference is unconsumed.

It refuses any other re-seat with reason 8. No re-seat bound rests on member counts or governance powers. A member whose device lost its state, and whose leaves no recorded `RootRecovery` cut off, returns by the first of three paths that it can take. When another device of its identity holds a leaf in the context, that device adds the new device by an own-device Commit (`09-security-model.md` §9.7.1, "Own devices"). Otherwise a device that holds a key its identity's key state lists `Current` in the `#active` role asks for a reset (`23-sync-and-offline-strategy.md` §23.5.1 trigger 4); a device whose key is gone gets a new `#active` key from a `KeyState` its identity's standing root signs (`09-security-model.md` §9.12 step 1, "Active Signing Key compromise"). An identity that can sign no `KeyState` records a `RootRecovery` (`09-security-model.md` §9.7.4.2), and once a Commit records that recovery and a key installed at or above it, the re-seat trigger holds and the member returns by a re-seat. That recovery cuts off the identity's leaves in every context, and sets every relying party's `ContinuityStanding` for it to `PendingReverify`. No re-seat removes a current leaf, so no re-seat request evicts a live device, whoever submits it.

**Join-time key.** A running context draws a random 32-byte `join_key` at founding, and no Commit rotates it. A suite move draws a new one (§5.16.8). Its group context commits `join_key_hash = SHA-256("SCP-CONTEXT-JOIN-KEY-V1:" ‖ join_key)`, and a joiner rejects a join-time key whose hash differs from it. A running context seals `join_key` to each joiner as `join_key_seal = enc (1,665) ‖ ct (48)`, the single-shot output of `HPKE Base(pk = the 0xFF01 key of the leaf that the Add at p_add places for that joiner, info = "SCP-CONTEXT-JOIN-KEY-GRANT-V1:" ‖ genesis_hash ‖ BE64(p_add) ‖ joiner (32), aad = "", pt = join_key)` under the suite of `09-security-model.md` §9.5, 1,713 bytes. A joiner refuses a `join_key_seal` of any other length or one that fails to open. Check 8 of §5.16.6 authenticates the key it opens, so the grant needs no sender authentication: no party without `join_key` can seal a key whose hash equals `join_key_hash`. Every seal under a join-time key draws its own 32-byte random salt:

```text
k      = HKDF(salt = salt, ikm = join_key, info = label, 32)
sealed = salt ‖ AES-256-GCM(k, nonce = 0^96, aad = genesis_hash, plaintext)
```

`label` is a head-route label: `SCP-CONTEXT-HEAD-SEAL-V1` for a head record, `SCP-CONTEXT-DIVERGENCE-SEAL-V1` for a divergence post ("Divergence post"), `SCP-CONTEXT-RESUBMIT-SEAL-V1` for a resubmission, `SCP-CONTEXT-EVIDENCE-SEAL-V1` for evidence (`09-security-model.md` §9.9.3 step 1), `SCP-CONTEXT-MISCONDUCT-SEAL-V1` for a context misconduct attestation (`07-trust-validation-and-capabilities.md` §7.4.2), `SCP-CONTEXT-FOUNDING-SEAL-V1` for a founding confirmation ("Founding confirmation"), `SCP-CONTEXT-CLOSE-SEAL-V1` for a close notice ("Close notice"), or `SCP-CONTEXT-REATTEST-SEAL-V1` for an operator's head re-attestation signature (§5.16.5, "Head re-attestation"). A chunk of evidence ("Records larger than one blob") is sealed under label `SCP-CONTEXT-EVIDENCE-CHUNK-SEAL-V1`, and a chunk of a close notice under label `SCP-CONTEXT-CLOSE-CHUNK-SEAL-V1`; neither is a head-route label, because a chunk travels at a chunk route. A reader of a blob at a head route opens it under every label and keeps it only when exactly one label opens it; that label names the record's kind, and a blob that opens under no label or under two is discarded. A member posts every record at its head route as "Records larger than one blob" states: as `0x00 ‖ R`, or, for a kind that table names, as a first blob and chunks. Members post sealed records at `head_route = SHA-256("SCP-CONTEXT-HEADS-V1:" ‖ join_key ‖ genesis_hash)` on nodes other than their running context's host node: on the node of every entry of the node list (`09-security-model.md` §9.6.3) other than the node that its context's address record names (§5.16.5, "Address record"). A reader subscribes to `head_route` on those nodes, and on every reconnect queries each of them for `head_route`, paging by `after_blob` from the cursor it kept for that node until that node returns no further blob or has returned `HEAD_ROUTE_PAGE_LIMIT` blobs in this reconnect (`09-security-model.md` §9.10.12, §9.18.11).

**Records larger than one blob.** A record `R` longer than `MAX_RECORD_CHUNK_BYTES` (`09-security-model.md` §9.18.11) travels as a first blob and chunks, and a shorter one travels in one node blob (`Max blob size`, 262,144 bytes). Evidence of tags 0x02, 0x03 and 0x04, an invitation bundle and a close notice can. Each kind names `A`, the part of the record a reader authenticates before it fetches any chunk, the check it runs on `A`, and its own bound on the record's length:

| Record | `A`: these fields of the record, in this order | Check on `A` before any chunk | Bound on `len(R)` |
|---|---|---|---|
| Founding evidence (`09-security-model.md` §9.9.3 step 1, tag 0x04) | `tag`, `g`, `si`, `se`, `bh` | `tag` is 0x04; `si` and `se` are empty, because evidence of the first condition fits one blob (`09-security-model.md` §9.9.3); `g` passes §5.16.6 check 3's operator-set conditions and check 4; `bh`'s record signatures come from at least `operator_threshold` distinct genesis operators, each verifying as log-anchored evidence under the host key it names | `MAX_EVIDENCE_CHUNKS` × `MAX_RECORD_CHUNK_BYTES` |
| Drop evidence (`09-security-model.md` §9.9.3 step 1, tag 0x02) | `tag`, `r`, `e` | `tag` is 0x02; `r` and `e` each carry record signatures of at least `operator_threshold` distinct operators, each verifying as log-anchored evidence under the assignment in force at its position on the reader's own verified chain ("Re-founding"); `e` names `r`'s position and the reader's `genesis_hash`; `e`'s `item_hash` differs from `r`'s `submission_hash`; `r` or `e` lies on the reader's own chain: `e` when its `entry_digest` is that of the reader's own verified entry at its position, `r` when the reader holds a receipt whose `receipt_digest` is `r`'s | `MAX_EVIDENCE_CHUNKS` × `MAX_RECORD_CHUNK_BYTES` |
| Observation evidence (`09-security-model.md` §9.9.3 step 1, tag 0x03) | `tag`, `e` | `tag` is 0x03; `e`'s `entry_digest` equals the reader's own entry at `e`'s position, and `e` carries record signatures of at least `operator_threshold` distinct operators, each verifying as log-anchored evidence under the assignment in force at its position on the reader's own verified chain; a reader that holds no entry at that position fetches nothing (`09-security-model.md` §9.9.3 step 1) | `MAX_EVIDENCE_CHUNKS` × `MAX_RECORD_CHUNK_BYTES` |
| Invitation bundle (§5.12.3.1) | the `operator_set ‖ genesis_rest` part of `genesis_record`, the chain entry of `add_entry`, the `BE32(m) ‖ m × assignment` part of `address_record`, `metadata_snapshot.structural` | the first field passes §5.16.6 check 3's operator-set conditions; the chain entry names the `genesis_hash` that field determines; each assignment verifies and is its operator's current assignment (§5.16.5, "Host assignment"), and the assignments name exactly the operators of `metadata_snapshot.structural`'s `current_operator_set`; the chain entry's record signatures come from at least that set's `operator_threshold` distinct operators, each verifying as log-anchored evidence under a host key those assignments name; the reader checks the genesis signatures and the address record's own signatures with `R`; then the invitee's consent check (§5.12.3.1 step 3) accepts `metadata_snapshot.structural` | `MAX_BUNDLE_CHUNKS` × `MAX_RECORD_CHUNK_BYTES` |
| Close notice ("Close notice") | `e`, `BE32(m) ‖ m × assignment` | `e` names the reader's `genesis_hash`; the assignments stand in ascending byte order of operators, no operator twice; `e`'s record signatures come from at least `operator_threshold` distinct operators of the reader's baseline `operator_set`, each verifying as log-anchored evidence under a host key that the notice's assignment for its operator names and that is `Current` in a host role at its `key_state_head` (§5.16.6 check 11) | `MAX_CLOSE_NOTICE_CHUNKS` × `MAX_RECORD_CHUNK_BYTES` |

A reader of a first blob under `SCP-CONTEXT-EVIDENCE-SEAL-V1` takes its row from the `tag` that begins `A`. A publisher posts a record `R` at its route and under its seal as `0x00 ‖ R` when `len(R)` is at most `MAX_RECORD_CHUNK_BYTES`: sealed and padded, that blob is at most 1 + 260,096 + 1,681 + 4 = 261,782 bytes, within one blob. Otherwise it splits `R` into `k = ⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉` chunks, so `k` is at least 2, every chunk `MAX_RECORD_CHUNK_BYTES` long except the last. It seals each chunk as the blob `s_i` under the record's chunk seal, which is the join-time key with label `SCP-CONTEXT-EVIDENCE-CHUNK-SEAL-V1` for evidence, the join-time key with label `SCP-CONTEXT-CLOSE-CHUNK-SEAL-V1` for a close notice, and the chunk seal of §5.12.3.1 for an invitation bundle, so no chunk opens under the seal of a record posted at a route. It posts, at the record's route and under the record's seal, the first blob `0x01 ‖ BE32(len(A)) ‖ A ‖ manifest`, where `A` is `BE32(len(f)) ‖ f` for each field its kind names, in order, and:

```text
manifest      = BE64(len(R)) ‖ BE32(k) ‖ k × SHA-256(s_i)        // sealed chunks as posted, in order, i from 0
manifest_hash = SHA-256("SCP-RECORD-MANIFEST-V1:" ‖ manifest)
chunk_route_i = SHA-256("SCP-RECORD-CHUNK-V1:" ‖ manifest_hash ‖ BE32(i))
```

It posts each `s_i` at `chunk_route_i` on the nodes it posts the record to, with the record's TTL. A reader rejects a single-form blob whose `R` is longer than `MAX_RECORD_CHUNK_BYTES`. It opens the first blob, and rejects it when `len(A)` exceeds `MAX_RECORD_HEAD_BYTES`, when `A` does not hold exactly its kind's fields, when its bytes end early or continue past the manifest's last hash, when `len(R)` exceeds its kind's bound, when `k` is not `⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉`, or when `len(R)` is at most `MAX_RECORD_CHUNK_BYTES`, which every first blob whose `k` is below 2 meets. It then runs its kind's check on `A`, and fetches no chunk until that check passes; an invitee fetches no chunk until its consent check also accepts. It keeps a blob from `chunk_route_i` only when SHA-256 of that blob equals the manifest's hash at index `i`, which it checks before it opens the blob under the record's chunk seal, and only when the opened chunk is `MAX_RECORD_CHUNK_BYTES` long, or `len(R) − (k − 1) × MAX_RECORD_CHUNK_BYTES` for the last. A route may hold other blobs, and the reader hashes each. It parses `R` only after it holds all `k` chunks, from their concatenation in order. It rejects `R` when any field `A` holds differs from that field of `R`, and it then checks `R` in full, as it checks a record that arrived in one blob. A reader that cannot obtain every chunk before the record's TTL ends holds no record.

This carrier admits a record of at most its kind's bound, with an `A` of at most `MAX_RECORD_HEAD_BYTES`. A context whose invitation bundle for a joiner exceeds `MAX_BUNDLE_CHUNKS × MAX_RECORD_CHUNK_BYTES`, or whose bundle's `A` exceeds `MAX_RECORD_HEAD_BYTES`, can admit no member. Evidence that exceeds `MAX_EVIDENCE_CHUNKS × MAX_RECORD_CHUNK_BYTES` cannot be posted. Every close notice whose item is at most `MAX_ITEM_BYTES` long is at most `MAX_CLOSE_NOTICE_CHUNKS × MAX_RECORD_CHUNK_BYTES` long (`09-security-model.md` §9.18.11), so it can be posted. No rule yet bounds either record below these limits (`00-open-questions.md`, "Bound and pruning of UCAN revocations and membership").

**Heads.** A member client binds its head and sequence into every submission (§5.16.5). It also publishes a head record after every reconnect, and every `HEAD_RECORD_INTERVAL_SECS` (600 s, `09-security-model.md` §9.18.11) while it runs, whether or not its context link is up, each with a `blob_ttl` of `HEAD_RECORD_BLOB_TTL_SECS` (1,200 s):

```text
head_digest = SHA-256("SCP-CONTEXT-HEAD-V1:" ‖ genesis_hash ‖ BE64(position) ‖ entry_digest
                      ‖ BE64(last_sent_sequence) ‖ member (32) ‖ BE32(leaf_index) ‖ key_state_head (32))
head_record = BE64(position) ‖ entry_digest ‖ BE64(last_sent_sequence) ‖ member ‖ BE32(leaf_index) ‖ key_state_head ‖ signature (4,732)
```

A member appends to its head record `BE32(len(e)) ‖ e`, where `e` is its `chain_entry` at the head record's position with its full `record_sig` set. A reader rejects a head record whose `e` names another position or another `entry_digest`, and one whose `e` fails the trigger of "Divergence post". When `e` passes that trigger and fails the count "Re-founding" states, the reader counts no proof from it and raises the alert of `09-security-model.md` §9.9.2.

Its member's `#active` key signs `head_digest`, and a reader verifies it as log-anchored evidence. A reader uses a head record only when its signer was a member at its named position.

**Divergence post.** A member client holds another chain's entry at position p when a verified head record ("Heads") or a divergence post that passes the checks below carries a `chain_entry` at p whose `entry_digest` differs from that of the client's own verified entry at p. The client then posts, at a position where no post of its own is still stored (a post lives `MAX_BLOB_TTL`, `09-security-model.md` §9.10.2),

```text
divergence_post = BE32(len(e)) ‖ e
```

where `e` is its own `chain_entry` at p with its full `record_sig` set. It posts it at its head route as `0x00 ‖ R` ("Records larger than one blob"), sealed under its join-time key with label `SCP-CONTEXT-DIVERGENCE-SEAL-V1`, with a `blob_ttl` of `MAX_BLOB_TTL` (`09-security-model.md` §9.10.2). When the other entry's `previous_hash` also differs from the `entry_digest` of its own verified entry at p − 1, and it holds that entry, it also posts that entry in the same form. The members of the two chains therefore walk down one position per post to the lowest position both sides hold. A reader of a divergence post checks, in this order, that the post's genesis hash is its context's, that it holds its own verified entry at the post's position, that the post's `entry_digest` differs from its own at that position, and that the post's entry passes the trigger: at least `operator_threshold` of its record signatures name as `operator` distinct identities that its own chain names as operators in an operator set in force at or below that position (§5.16.4), which it checks before it resolves any signer's key-event log, and each such signature verifies under a host key `Current` in a host role at its named `key_state_head` (`09-security-model.md` §9.9.3), with no check of which of that operator's assignments names the host key. It discards a post that fails any check. The reader counts both its own entry and the posted entry under the assignments its own chain puts in force at that position ("Re-founding"). Two entries at one position that pass that count are an equivocation proof (`09-security-model.md` §9.9.3), and the evidence it builds carries the first such pair it holds. A posted entry that passes the trigger and fails the count raises the alert of `09-security-model.md` §9.9.2, and the walk continues below it.

**Founding confirmation.** A genesis operator whose §5.16.6 check 9 passes posts, sealed under its join-time key with label `SCP-CONTEXT-FOUNDING-SEAL-V1` at its head route,

```text
founding_digest       = SHA-256("SCP-CONTEXT-FOUNDING-OK-V1:" ‖ genesis_hash ‖ operator (32) ‖ key_state_head (32) ‖ entry_digest_2 (32))
founding_confirmation = operator ‖ key_state_head ‖ entry_digest_2 ‖ signature (4,732)     // 4,828 bytes
```

where `entry_digest_2` is the `entry_digest` of position 2 that its Welcome's chain entry names and `signature` is its `#active` key's signature over `founding_digest`, verified as log-anchored evidence at `key_state_head`. It posts its confirmation with a `blob_ttl` of `MAX_BLOB_TTL` (`09-security-model.md` §9.10.2). A client records that its check 9 passed, and when its operator's log marks the signing key `Compromised` it posts a new confirmation under its current key.

**Close notice.** A member client that merges a closing Commit (§5.10) posts, sealed under its join-time key with label `SCP-CONTEXT-CLOSE-SEAL-V1` at its head route,

```text
close_notice = BE32(len(e)) ‖ e ‖ BE32(len(i)) ‖ i ‖ leaf_key (32) ‖ BE32(sender_leaf_index) ‖ BE32(m) ‖ m × assignment
```

where `e` is that Commit's `chain_entry` with its full `record_sig` set, `i` is its item, whose item hash `e` names, `leaf_key` is that Commit's sending epoch's `MLS-Exporter("SCP-GOVERNANCE-LEAF-V1", context, 32)` (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Encryption"), `sender_leaf_index` is the committer's leaf index in that epoch, and the assignments are those in force at `e`'s position for each operator that signed `e`, in ascending byte order of operators. A member client posts its notice with a `blob_ttl` of `MAX_BLOB_TTL` (`09-security-model.md` §9.10.2). A notice needs `operator_threshold` operator signatures over its item, and a key other than the sending epoch's fails the AEAD check, so no member fabricates one that §5.16.6 check 11 accepts. `leaf_key` opens only that Commit's leaf block and the vote records and signatures in its `side`. A receiver already derives `leaf_key` to decrypt both. For a closing Commit only, it keeps that key, in a `Zeroizing` buffer, until it has posted its notice, and then drops it. This is an exception to §7.3.1.1's "dropped before the merge returns". Every holder of its context's join-time key reads a notice, and no Commit rotates that key ("Join-time key"), so every member removed before the close and every joiner whose Welcome failed a check reads, through the notice and later head records, a `CloseContext`'s proposal and the identity of each voter (`00-open-questions.md`, "Join-time key rotation on Remove").

**Resubmission.** A submitter whose submission a running context refuses or never answers posts `BE8(0x05) ‖ BE32(len(submission)) ‖ submission`, sealed under its join-time key with label `SCP-CONTEXT-RESUBMIT-SEAL-V1`. It posts that record at its head route ("Join-time key") with a `blob_ttl` of `MAX_BLOB_TTL` (`09-security-model.md` §9.10.2). Any member that reads it and finds that submission absent from its chain resubmits that submission unchanged as the `side` of a kind-0x05 submission (§5.16.5, "Submission"), and a running context treats that resubmission as its original sender's submission, checking its inner `ad` and `sender_seq`.

**Re-founding.** A member client starts re-founding only on a proof (`09-security-model.md` §9.9.3) that counts, or on its own observation of an invalid item. A proof counts only when every record it carries bears record signatures of at least `operator_threshold` distinct operators, each verifying as log-anchored evidence (§5.16.5, "Attribution") under a host key that its operator's assignment in force at that record's position names; a signature counts whether or not its operator's log later marks its host key `Compromised`, because that mark changes only attribution (§5.16.5, "Attribution"). For an equivocation or a drop, one of its two records also lies on that member's own verified chain, and that chain decides which assignments are in force at their position. For founding evidence, its genesis record is that member's own, and its assignments are those of the start record it carries. So no party below its context's operator threshold makes a proof that counts. Unreachability starts no re-founding.

### 5.16.8 Suite Move

A suite move replaces a context's MLS group with a new one under a later row of the suite table (`09-security-model.md` §9.5). `13-versioning-and-protocol-evolution.md` §13.8.2 states when it happens and what it means for a member. It is MLS reinitialization (RFC 9420 §11.2) with one departure, stated under "The opening item". It takes two consecutive chain positions, p and p + 1.

**Suite packages.** A member client whose release implements a later row than its context's mints a KeyPackage under that row's suite, for that context alone, and submits it over its context link as a submission of kind 0x06: its `side` has the layout "Return" below gives, with no frames, its `mls` is empty, and its `class` and `sender_seq` are 0. It sends one per leaf it holds, again when the package it sent expires, and again after a host move, and on each link only once it has caught up there and found no ReInit Commit. The running context checks that `sender` and `leaf_index` are the leaf the link proved, that the KeyPackage passes the checks of `09-security-model.md` §9.7.1 that an Add's would, and that its identity is `sender`. It keeps the latest package of each leaf and discards that leaf's earlier one. A suite package joins no chain and gets no receipt, so a client never treats one as unanswered. A running context refuses one with reason 15 when it does not implement `suite` or `suite` is no later row than its context's, and with reason 11 when another check fails. The client keeps the private keys of every package it sent until that package expires or the client installs the new group, because the running context may use a package after the client sent a later one.

**Before the move.** The leaf operator lists a host wrapping key under the new suite and assigns it, which a host-change record puts on the chain and which replaces the storage key (§5.16.2 item 9). A running context starts no suite move while its leaf operator's assignment in force names a host wrapping key of another KEM than the new suite's.

**The ReInit Commit.** At position p the context leaf commits one ReInit proposal (RFC 9420 §12.1.5) and nothing else, as a context Commit (kind 0x10) of class 3 with an empty governance block, no UpdatePath, and a `side` whose four fields are each empty (16 zero bytes). Let E be the context epoch in which it is sent, and `base` = E + 1. The proposal's fields are:
- `version`: `mls10`;
- `cipher_suite`: the new suite;
- `group_id`: `SHA-256("SCP-MLS-GROUP-ID-V2:" ‖ genesis_hash ‖ context_metadata_key ‖ BE16(suite) ‖ BE64(base))`;
- `extensions`: the extensions of the current group context, in their order, with these members of the `0xFF02` extension changed: `epoch_base` to `base`, `binding_epoch` to `base` + 1, `context_leaf_index` to 0, `context_update_run` to 0, `key_positions_hash` recomputed with every non-null `leaf_index` of a `reseat` set to `null`, because the new tree has other indices, and `join_key_hash` to the hash of a join-time key the running context draws for the new group.

A member recomputes every one of those values except `join_key_hash`, and rejects a ReInit Commit that differs in any of them, that a member leaf commits, or whose `cipher_suite` its suite table lists at no later row than the context's own. A client MUST decode a ReInit proposal whose `cipher_suite` it does not implement, and read the field as a 16-bit number; it MUST NOT treat the unknown number as a decoding failure. A member whose table does not list `cipher_suite` accepts the Commit when every other check passes, because an older release cannot tell a newer suite from an invented one. It stops submitting and reports `SuiteUpdateRequired`. It reports that until a release it runs lists the suite, and it never judges a ReInit Commit invalid for naming a suite its table does not list, because a move may skip a row and members would then differ by the releases they passed through. Only a threshold of the context's operators can put such a Commit on the chain, and those operators can already stop the context by refusing every submission.

After the ReInit Commit the old group accepts nothing more (RFC 9420 §11.2). The pseudonym schedule, the TTL deadline and every other rule that reads genesis facts run on unchanged.

**The opening item.** At position p + 1 the context leaf appends the opening item, kind 0x12:

```text
opening_item = BE32(len(welcome)) ‖ welcome ‖ join_key_box (48)
join_key_box = AES-256-GCM(k, nonce = 0^96, aad = genesis_hash, join_key)
k            = MLS-Exporter("SCP context suite move join key", genesis_hash, 32)     // of the new group's MLS epoch 1
```

The running context creates the new group with the parameters of the ReInit proposal and a fresh context leaf at leaf index 0, attested by the host key `context_leaf_key` names. One Commit then adds one leaf from each suite package it holds for a leaf that is in the old group and current there, in ascending order of the old leaf indices, with the resumption PSK of usage `reinit` over the old group's last epoch. That Commit creates MLS epoch 1, which is context epoch `base` + 1. `welcome` is its RFC 9420 Welcome with the ratchet tree in it. `k` encrypts one message, so its nonce is fixed. The running context chooses no other set: it leaves out a leaf only when it holds no valid package for it. When it holds none at all, the Commit adds no leaf and `welcome` is empty, and every member returns as below. A member opens no link under the new suite before it has read this item.

RFC 9420 §11.2 has the new group hold every member of the old one. An SCP suite move departs from that: a leaf with no suite package is left out, and its identity stays a member of the context without a leaf. SCP can do so because the governance state, and not the tree, says who is a member.

**One durable step.** A running context builds both items, and stores the new group's state and both signed entries, in one durable write before it sends either. It appends nothing between them and starts no host move between them. A context whose chain ends at a ReInit Commit, because its host computer was lost during that write's publication, is resumed only by a running context that holds that state.

**What the running context keeps.** Once both items are durable, the running context deletes every secret of the old group, except the `sender_data_secret` and `encryption_secret` of context epoch E, which it keeps until it merges its next Commit, for the reason §5.16.2 item 11 gives. It keeps the old group's last public tree until the next suite move, to answer a member that was offline ("A member that was offline during the move").

**What a member checks.** A member that merged the ReInit Commit, and that holds the private keys of a suite package, opens the Welcome and installs the new group only when:
1. the Welcome's group ID, ciphersuite, version and extensions equal those of the ReInit proposal, its MLS epoch is 1, and it carries the resumption PSK of usage `reinit` for the old group's last epoch, and no other PSK;
2. the leaf at index 0 is a context leaf that passes §5.16.6 check 7;
3. every other leaf passes the checks of `09-security-model.md` §9.7.1 for a tree a member did not build, its identity held a leaf in the old group, no identity holds more leaves than it held there, and none is a leaf of the old group;
4. `join_key_box` opens, and the hash of the key it holds equals `join_key_hash`;
5. it finds its own leaf.

A failure of check 1, 2, 3 or 4 is its own observation of an invalid item. A member whose client sent a suite package and that finds no leaf of its own reports `SuiteMoveOmitted` to the application and returns as below. A member that implements the new suite but holds no private key for a leaf in the Welcome returns the same way when its identity holds no current leaf.

Every member deletes the old group's epoch secrets when it merges the ReInit Commit. It keeps only the resumption PSK of that group's last epoch, while it holds the private keys of an unexpired suite package, and deletes that PSK when it installs the new group, returns, or the last such package expires. The opening item starts a new segment (§5.16.2 item 11), so an application message encrypted in the old group and not yet on the chain is refused with reason 1, and its sender encrypts it again in the new group. Its leaf's signature key is new, so a proposal or vote it signed under its old leaf key counts no more, as after a reset (`23-sync-and-offline-strategy.md` §23.5.3). Its client signs again each of its own proposals and votes that is still pending.

**Head routes.** The new join-time key gives a new `head_route`. A member posts only to the new route after the move. It reads the old route under the old key, for records posted before the move, until `MAX_BLOB_TTL` after it installed the new group, and then deletes the old join-time key.

**Return.** A member of the context whose identity holds no current leaf in the new group (`09-security-model.md` §9.7.1, "Current") opens a context link in mode 0x05 and sends

```text
Prove = identifier (32) ‖ Sign(#active, SHA-256("SCP-CONTEXT-CONN-RETURN-V1:" ‖ genesis_hash ‖ identifier ‖ SHA-256(Hello ‖ Accept)))
```

which the running context verifies under the attestation class. On that link the running context accepts one submission, of kind 0x06, whose `sender` is `identifier`, whose `leaf_index`, `class` and `sender_seq` are 0, and whose `side` is

```text
side = BE16(suite) ‖ BE32(len(key_package)) ‖ key_package ‖ BE32(n) ‖ n × (BE32(len(frame)) ‖ frame)
```

where `suite` is the context's own and each `frame` is the body of a `KeyHistoryAdvance` for `identifier`. In a suite package `n` is 0. The frames let a member that changed its keys while it was away bring its recorded key position up to date itself, because in a context whose other members have not returned no one else can.

The running context then authors a return Commit: a context Commit (kind 0x10) of class 2, with its Welcome in `side`, whose proposals are, in this order, one `KeyHistoryAdvance` per frame, one Remove for each leaf of `identifier` in the tree, one Add of the KeyPackage, and the GroupContextExtensions proposal of §5.13.3 rule 11. The running context admits a return, and a member accepts a return Commit, only when, against the tree and governance state at p − 1 and the key positions that the Commit's advances leave:
1. the group's `epoch_base` is above 0, and the committer is the context leaf;
2. `identifier` is a member in the governance state, and the group is not closed;
3. no leaf of `identifier` is current, and the re-seat trigger of `09-security-model.md` §9.7.1 does not hold for it on the key positions recorded before this Commit, because such a member returns by a re-seat and its bound. A return whose own advances record a new `RootRecovery` is admitted: it removes every leaf that recovery cut off, and the next one would need another `RootRecovery`;
4. every advance is valid and names `identifier`, and they stay within the per-Commit bounds of `09-security-model.md` §9.7.1;
5. the KeyPackage is of the context's suite, passes the checks of `09-security-model.md` §9.7.1, binds `identifier`, and is current.

A return Commit derives one `KeyPositionRecorded` leaf when it carries an advance, and otherwise no leaf and an empty block. It derives no `MemberLeft`, `MemberJoined` or `MemberReset`, because the member never left, and leaves its role and join point as they were. The running context delivers a join bundle over the link (§5.16.6), and its receipt for the Commit answers the submission. The returning member checks the bundle as every joiner does, and when it had merged the ReInit Commit it also checks that the group's ID, suite and `epoch_base` are the ones that Commit named, or belong to a later move.

An identity returns with one device. That device adds the others by own-device Commits. A device whose sibling already holds a current leaf does not return; the sibling adds it.

A holder of an identity's `#active` key can return in the owner's place, as that holder can also ask for a reset (`23-sync-and-offline-strategy.md` §23.5.1). It needs only the running context for this, where a reset needs another member. The owner learns of it when the running context refuses the owner's own return with reason 8, and its client then reports an unrequested return. The owner replaces the stolen `#active` key by a `KeyState` its root signs, which makes the thief's leaf no longer current once recorded, and returns with a frame that carries that event. Its return Commit removes the thief's leaf.

**A member that was offline during the move.** Its leaf is in no current tree, and it may not know the new suite. A running context therefore answers a `Hello` whose `suite` is that of the group before the last move, and accepts a member-mode `Prove` under a leaf of that group's last tree. On that link it accepts only frames 0x05, 0x0A, 0x0B and 0x0C, sends only frames 0x04, 0x07, 0x0A, 0x0B and 0x0C, with entries through position p + 1, and refuses every submission with reason 1. A client opens this link after `refuse_from` too, to read only (`13-versioning-and-protocol-evolution.md` §13.8.2): host keys sign each entry, and the link carries nothing the old group did not already encrypt.

The member catches up through p, and then installs the new group from the opening item when it had sent the package that item used. When it cannot catch up to p, because it lost the state of an epoch, it cannot open the Welcome, which needs the old group's last resumption PSK. Its leaf stands in the new group, so it returns as a member whose device lost its state does (§5.16.7, "Re-seat"). Its `ResetRequest` names, as `replaced_leaf_key_hash`, the hash of the leaf signature key in the package the opening item used.

**Removing a member that holds no leaf.** A governance action that removes a member, or a member's leaf, applies to a member that a move left without a leaf: it carries no Remove proposal, and derives the leaves it would derive with one (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6). The member then fails condition 2 and cannot return.

**Broadcast contexts.** The authors group moves as any group does. A subscriber holds no leaf, so the move leaves it none to lose: its client registers again with a wrapping key of the new suite, and each author seals its new broadcast key to that key (§5.14.3).
