# 22. Human-Readable Addressing

## 22.1 Design Principles

SCP identifiers are cryptographic — an identity's identifier is the digest of its inception event (`09-security-model.md` §9.7.4.2 R13) and a context ID is a hex-encoded hash. These are canonical at the protocol level and will remain so. But cryptographic identifiers fail the verbal handoff: "join my app" or "find me at ___" requires something a human can say and an agent can resolve.

The addressing layer adds a **resolution protocol** that accepts human-readable strings and returns identity identifiers or context IDs. It does not replace cryptographic identifiers, create a global namespace, or require centralized infrastructure. Handles are resolution hints — they narrow search. They never define identity.

**Primary mechanism: context handles.** SCP-native, DNS-free, community-governed. This is where the spec's weight is. Contexts (§6.2.2B [no such section]) already provide searchable registries — this section extends them with handle registration and lookup.

**Local floor: petnames.** User-assigned names stored in identity private state (§3.7). Always work, zero infrastructure, zero governance. Petnames also close the disambiguation loop — when an unscoped query returns multiple candidates, the user's choice becomes a petname, resolving future ambiguity permanently.

**External identity bridge: attestation-backed handles.** Identity attestations (§3.5) already bind external platform handles (`@alice` on X) to identifiers. This section adds a reverse-lookup index so agents can resolve external handles to identifiers.

**Web compatibility extension: domain handles.** For organizations and individuals who already have domains, `.well-known/scp` (§18.3) is extended with a handles map. This is the same role `.well-known/scp` already plays — an optional web on-ramp, not self-certifying, not required. Not a protocol pillar.

**Graceful degradation.** Petnames always work (zero infrastructure). Context handles work with SCP infrastructure only. Attestation handles work if external platforms exist. Domain handles work if DNS exists. Each is independently useful; none is required. Remove any layer and the rest continue functioning.

**Historical context.** Zooko's triangle (2001) identified tensions between human-readable, decentralized, and secure naming. Modern systems — AT Protocol's domain handles, blockchain naming (ENS, Handshake), Nostr's NIP-05 — demonstrate that the tradeoffs are more nuanced than a strict trilemma, depending on trust model and infrastructure assumptions. SCP's layered approach sidesteps the framing entirely: different resolution paths make different tradeoffs, the protocol carries explicit trust metadata on every resolution result, and the identifier remains canonical regardless of which path was used to find it.

## 22.2 Address Format

All SCP human-readable addresses use a single canonical text format:

```
<local-part>@<scope>
```

**`local-part`:** The name portion. Case-insensitive, Unicode-normalized (NFC). Restricted to lowercase ASCII letters, digits, hyphens, underscores, and periods: `[a-z0-9._-]`. Maximum 64 characters. Leading and trailing hyphens/periods are not allowed. Consecutive periods are not allowed.

**`scope`:** The resolution context — determines how the local-part is resolved. Either a DNS domain or a scope name. Scope names (non-domain scopes) are constrained to `[a-z0-9-]`, max 64 characters, no leading or trailing hyphens (§22.3.5). The absence of a dot (`.`) in the scope is the syntactic discriminator that routes to scope-based resolution rather than domain-based resolution.

**Scope disambiguation.** Scope type is determined by syntactic inspection:

| Pattern | Resolution path | Example |
|---------|----------------|---------|
| Scope contains a `.` | Domain handle (§22.6), then attestation fallback (§22.5) | `alice@example.com` |
| Scope has no `.` | Scope-based resolution (§22.3.3, §22.3.5) | `alice@cooking-community` |
| No `@` separator, starts with `@` | Attestation-backed handle (§22.5) | `@alice_on_x` |
| No `@`, no prefix (bare name) | Unscoped — try all layers | `alice` |

**Domain vs. attestation ambiguity.** A scoped address like `alice@x.com` could be a domain handle (X operates `.well-known/scp` with a handles map) or an attestation handle (an SCP user attested they are `@alice` on X). The protocol does not attempt to distinguish these syntactically — no hardcoded platform list, no heuristic. Instead, scoped addresses containing a `.` always resolve domain-first (fetch `.well-known/scp`), then fall back to attestation lookup if the domain either doesn't serve `.well-known/scp` or doesn't contain the requested handle. Both paths are tried; results are merged with their respective trust levels. This avoids the need for any protocol-maintained registry of "known platforms."

### 22.2.1 Address Types

Two address types share the same format:

- **Identity addresses** resolve to an identifier.
- **Context addresses** resolve to a context ID + relay URLs.

The `local-part` does not encode which type it is. Resolution determines the type. The address `recipes@cooking-community` might resolve to a context, an identity, or both. The resolver returns typed results:

```
AddressResolution:
  | Identity  { did, trust_level, resolution_path }
  | Context   { context_id, relay_urls, mode, trust_level, resolution_path }
```

Agent capabilities are not part of the addressing layer. A handle resolves to an identifier, and the identity's own service record carries its self-asserted capability URIs (`03-identity.md` §3.10.13). A handle registry caching capabilities would be stale by design — capabilities change when agents are updated, and the service record reflects the current state. Contexts already provide capability search via `agent_search` (§6.2.2B [no such section]).

### 22.2.2 Normalization

Before resolution, addresses are normalized:

1. `local-part` is lowercased and NFC-normalized.
2. `scope` is lowercased.
3. Leading/trailing whitespace is stripped.
4. The `@` separator is literal (not percent-encoded).

Two addresses that normalize to the same string are considered identical.

## 22.3 Context Handles (Primary Mechanism)

Context handles are the primary human-readable addressing mechanism. They are SCP-native, DNS-free, and community-governed. Each context is its own namespace with its own authority.

**Format:** `<name>@<scope-name>`

**Examples:**
```
alice@cooking-community
recipes@cooking-community
translator-ja@global-services
```

### 22.3.1 Handle Outlets

Contexts that support handles expose three additional standard outlet schemas alongside the existing `agent_search`/`agent_register`/`agent_deregister` outlets (§6.2.2B [no such section]). These are conventions, not mandates — a context with discovery outlets opts into handle support by implementing these outlets.

```
handle_register(handle, target, metadata?) → confirmation
  input:  {
    handle:      string,          // the local-part to register
    target:      HandleTarget,    // what the handle points to (see below)
    metadata:    {                // optional descriptive metadata
      description: string?,
      tags:        [string]?
    }
  }
  output: {
    status:    "registered" | "conflict" | "ownership_mismatch" | "capacity_exceeded",
    entry_id:  string?                     // present when status = "registered"
  }

  HandleTarget:
    | Identity  { did: Identifier }
    | Context   { context_id: hex, relay_urls: [url] }
```

```
handle_lookup(handle, type_filter?) → results
  input:  {
    handle:      string,                              // the local-part to look up
    type_filter: ("identity" | "context")?            // optional type constraint
  }
  output: {
    results: [HandleResult]
  }

  HandleResult:                    // sum type matching HandleTarget
    | Identity  {
        handle:        string,
        did:           Identifier,
        registered_at: timestamp,
        metadata:      object
      }
    | Context   {
        handle:        string,
        context_id:    hex,
        relay_urls:    [url],
        registered_at: timestamp,
        metadata:      object
      }
```

```
handle_deregister(handle, did) → removal
  input:  {
    handle: string,       // the local-part to deregister
    did:    Identifier     // registrant's identifier (must match owner)
  }
  output: { removed: bool }
```

The `did` parameter in `handle_deregister` is explicit rather than inferred from the request signature — this ensures the outlet schema is self-documenting and the identity-to-handle ownership check is visible in the interface. Writers verify that the request signature matches the provided identifier and that the identifier owns the handle.

**Uniqueness.** A context with discovery outlets enforces handle uniqueness within its own namespace. `handle_register` returns `{ status: "conflict" }` when another identity already holds the requested handle. The handle uniqueness constraint applies per local-part: there can be at most one `alice` in a given context, regardless of target type. Governance determines conflict resolution policy (first-come-first-served, admin-arbitrated, etc.).

**Capacity limits.** `HandleRegistry` implementations SHOULD enforce a `max_entries` limit (recommended default: 10,000) to prevent resource exhaustion. Registrations that would exceed the limit return `{ status: "capacity_exceeded" }`. This matches the `ScopeRegistry` capacity model (§22.3.5).

**Ownership and verification.** The registrant's identity (authenticated via the signed request) is the handle owner. Only the owner can update or deregister. All handle outlet requests MUST carry the registrant's `#active` signature over the request payload. Writers MUST verify the signature before processing. The event log entry for a registration includes the full signed request as payload, making verification replayable by any party with access to the event log. The ownership chain is: identity-signed request → writer verifies signature cryptographically → event log records the registration with the signed payload and owner identifier.

**Signature verification scheme.** Handle outlet requests use the same identity-authentication mechanism as context reader requests (§6.2.2B [no such section]). The signature is constructed as follows:

1. **Canonical payload.** The request payload is serialized to canonical JSON (keys sorted lexicographically, no whitespace, no trailing commas). This produces a deterministic byte sequence regardless of JSON serialization library.
2. **Signed content.** The signed bytes are: `"SCP-HANDLE-OUTLET-V1:" || outlet_name || ":" || canonical_json_bytes`, where `outlet_name` is one of `"handle_register"`, `"handle_lookup"`, `"handle_deregister"`, `"scope_register"`, `"scope_lookup"`, `"scope_deregister"`, and `||` denotes byte concatenation. The domain prefix `"SCP-HANDLE-OUTLET-V1:"` prevents cross-protocol signature reuse. Scope outlets sign with their own outlet name (e.g., `"scope_register"`), not the corresponding handle outlet name (`"handle_register"`). This maintains domain separation — a signature over a scope registration cannot be replayed as a handle registration, and vice versa.
3. **Signature algorithm.** The composite signature of §9.5 of the security-model spec, using the `#active` signing key of the identity that issues the request — the requester's own, or an agent identity's where an agent initiates it under a UCAN delegation (`09-security-model.md` §9.1 invariant 1).
4. **Transport.** The signature is carried as an additional field in the outlet call request envelope:
   ```
   {
     "input": { ... },                    // the outlet's input payload
     "requester_did": "<scp-identifier:requester>", // explicit for verification
     "signature": "<base64url(composite-sign(signing_key, signed_content))>",
     "signing_key_id": "#active"          // which verification method signed
   }
   ```
5. **Writer verification.** The writer derives the `requester_did`'s key state by replaying its key-event log (`03-identity.md` §3.10.4), takes the key that state names in the `signing_key_id` role, and verifies the composite signature over the reconstructed `signed_content`. If verification fails, the request is rejected. The writer MUST hold a key state resolved within the last 300 seconds or cached under a valid bound (§9.10.7).

**Two-tier model.** Handle outlets follow the same two-tier architecture as existing discovery outlets (§6.2.2B [no such section]). Writers (MLS members) process handle registrations. Readers (identity-authenticated, unbounded) perform handle lookups. Registration is a write operation processed by writers; lookup is a read operation available to all.

**Instance scope.** Handle registries are **per-context within a single `SCP` instance** (ADR-048). Each `SCP` instance maintains its own in-process registry state keyed by context ID; two `SCP` instances in the same process do not share handle-registry storage. The authoritative registry lives inside each context (replicated via the context event log to all MLS members) — the `SCP`-instance-local registry is an in-memory materialized view of that context state. Cross-instance convergence happens through the context event log, not through any process-global cache. This clarification matches the existing semantics; it is not a semantic change.

### 22.3.2 Scope Naming

Contexts with discovery outlets have a `name` field in their metadata (§5.7). The name used as the `scope` in addresses is this metadata name, normalized: lowercased, spaces replaced with hyphens, non-alphanumeric characters (except hyphens) removed. This normalized form is the **canonical scope name**.

Example: A context with metadata name "Cooking Community" has canonical scope name `cooking-community`.

The SDK ships with a mapping of default `BootstrapContextEntry` values (§22.11.6) to their canonical scope names. This mapping serves as a **bootstrap cache** — a local starting point for scope resolution that avoids a network round-trip for well-known scopes. The protocol-level mechanism for scope-to-context resolution is `scope_lookup` via scope outlets (§22.3.5). The SDK-local mapping is populated from bootstrap defaults and updated from `scope_lookup` results. Apps can add domain-specific contexts with their own scope names.

**Scope name collisions.** Two contexts in different scope registries may register the same scope name. Intra-registry conflicts are prevented by `scope_register`'s conflict detection — a scope name maps to at most one context within a single registry (§22.3.5). Cross-registry conflicts are resolved by registry priority in the SDK's bootstrap configuration: the first matching registry in the priority order wins, with the resolution path metadata identifying which registry produced the result. Users can disambiguate by specifying a context explicitly in client UI (selecting from a list rather than typing a scope name).

### 22.3.3 Resolution Flow

```
1. Client receives "alice@cooking-community"
2. Parse: local-part = "alice", scope = "cooking-community"
3. Scope has no "." → scope-based resolution (two-hop model, §22.3.5)
4. Check SDK-local scope cache for "cooking-community"
   a. Cache hit → use cached context ID (skip to step 6)
   b. Cache miss → query bootstrap context(s) via scope_lookup("cooking-community") (§22.3.5)
5. Get scope result: Context { context_id: "a1b2c3...", relay_urls: ["wss://..."] }
   Update SDK-local scope cache with the result
6. Connect to resolved context via MLS group join.
   The SDK MUST verify that the connected context's ID matches the context_id
   returned by scope_lookup. This verification is provided by MLS group joining —
   the GroupContext authenticates the context_id.
   Call handle_lookup("alice")
7. Get result: Identity { did: "<scp-identifier:alice>" }
8. Resolve the identifier by replaying its key-event log over the node
   network (self-certifying, `09-security-model.md` §9.7.4.2 R2)
9. Return AddressResolution::Identity {
     did: "<scp-identifier:alice>",
     trust_level: DiscoveryContextVerified,
     resolution_path: {
       layer: "DiscoveryContext",
       source: "cooking-community",
       source_id: "a1b2c3...",
       scope_registry_id: "<bootstrap-context-id>",
       scope_registry_source: "limn-bootstrap"
     }
   }
```

### 22.3.4 Handle Registry Template

A new well-known context template for contexts with discovery outlets that serve as handle registries:

```
Template: "scp:template/handle-registry"
  mode:          Encrypted
  ceiling:       [messagesRead, messagesWrite, outletRegister, outletInvokeAll]
  ceiling_policy: immutable
  roles:
    admin:       all capabilities + memberInvite, roleAssign
    registrar:   messagesWrite, outletInvokeAll      // processes registrations
    reader:      messagesRead                      // identity-authenticated readers (unbounded)
  governance:    single-admin
  memory_scope:  full
  outlets:         handle_register, handle_lookup, handle_deregister,
                 scope_register, scope_lookup, scope_deregister,
                 agent_search, agent_register, agent_deregister
```

This template is a starting point. Contexts can customize governance, add outlets (reputation scoring, category browsing), or restrict registration policies via context governance. The template follows the two-tier model: bounded registrars/admins (MLS members), unbounded readers.

### 22.3.5 Scope Outlets (Namespace Registration)

Scope outlets provide protocol-level registration of scope names — the mapping from human-readable namespace names (the part after `@` in addresses like `alice@cooking-community`) to context IDs. Scope outlets use **independent structs for all types**, with separate storage. See ADR-043 for the design decision and security analysis.

**Types.** All scope types are independent structs. Scope types are conceptually distinct from handle types — scopes are namespace registrations ("the phone book for namespaces"), while handles are participant registrations ("the phone book for participants"). Every scope type has its own struct definition:

```
// All scope types are independent structs
ScopeRegisterParams   { name: String, target: ScopeTarget, metadata: Option<ScopeMetadata> }
ScopeLookupParams     { name: String }
ScopeDeregisterParams { name: String, did: Identifier }
ScopeRegisterResult   { status: ScopeRegisterStatus, entry_id: Option<String> }
ScopeLookupResult     { results: Vec<ScopeEntry> }
ScopeDeregisterResult { removed: bool }
ScopeEntry            { name: String, target: ScopeTarget, owner_did: Identifier, registered_at: u64, metadata: ScopeMetadata, entry_id: String }
ScopeMetadata         { description: Option<String>, tags: Option<Vec<String>> }
ScopeTarget           { context_id: String, relay_urls: Vec<String> }
ScopeRegisterStatus   :: Registered | Conflict | Updated
```

Callers always use the `Scope*` names. The independent struct definitions reflect the conceptual separation at the type level — no scope type shares a definition with any handle type.

**Separate storage.** `ScopeRegistry` is its own struct with its own `HashMap<String, ScopeEntry>`. It is NOT a `HandleRegistry` instance. Scope entries and handle entries never share storage. A context that supports both scope outlets and handle outlets has two registries — one `ScopeRegistry` for scope-to-context mappings and one `HandleRegistry` for name-to-identifier/context mappings. This eliminates cross-type namespace collision by construction.

**Scope outlets (operate on `ScopeRegistry`):**

| Scope Outlet | Handle Analogue | Additional Constraints |
|------------|----------------|----------------------|
| `scope_register` | `handle_register` | `ScopeTarget` is context-only by construction; validates scope name via `validate_scope_name()` |
| `scope_lookup` | `handle_lookup` | Validates scope name via `validate_scope_name()`; returns only context targets (enforced by `ScopeRegistry` construction) |
| `scope_deregister` | `handle_deregister` | Validates scope name via `validate_scope_name()` |

**`validate_scope_name()` rules.** Scope names are more constrained than general handle local-parts (§22.2):

| Rule | Rationale |
|------|-----------|
| Charset: `[a-z0-9-]` only | Matches §22.3.2 normalization output. No underscores (stripped by normalization), no periods (see below). |
| No periods (`.`) | Periods are the syntactic discriminator between scope-based and domain-based resolution (§22.8.1). A scope name containing a dot would be misrouted to the domain resolution path. |
| Length: 1-64 characters | Consistent with handle local-part maximum (§22.2). |
| No leading or trailing hyphens | Consistent with DNS label conventions and general handle rules. |

**Charset choice: `[a-z0-9-]` without underscores.** The handle local-part charset is `[a-z0-9._-]` (§22.2). Scope names exclude both `.` (resolution discriminator) and `_` (underscore). Underscores are excluded because §22.3.2 normalization strips non-alphanumeric characters except hyphens — a scope name containing an underscore would normalize to a different string, creating a mismatch between the registered name and the normalized form used for resolution. The scope charset is the exact output alphabet of §22.3.2 normalization.

**Validation, not normalization.** `validate_scope_name()` is a validator — it rejects non-conforming names and returns an error. It is not a normalizer — it does not transform input. Callers must pass already-normalized names (e.g., output of §22.3.2 normalization). This prevents silent mismatches where a name passes validation after transformation but the caller stores the pre-transformation form.

**`scope_register` — register a scope name:**

```
scope_register(params: ScopeRegisterParams) → ScopeRegisterResult
  input:  ScopeRegisterParams {
    name:     string,          // scope name to register (validated by validate_scope_name)
    target:   ScopeTarget,     // context-only by construction { context_id, relay_urls }
    metadata: ScopeMetadata?   // optional descriptive metadata
  }
  output: ScopeRegisterResult  // { status: "registered"|"conflict"|"updated", entry_id? }

  ScopeRegistry::register() validates the scope name. ScopeTarget is context-only by
  construction — no identity variant exists. Same-owner re-registration atomically updates
  the existing entry and returns status "updated" with the existing entry_id.
```

**`scope_lookup` — look up a scope name:**

```
scope_lookup(params: ScopeLookupParams) → ScopeLookupResult
  input:  ScopeLookupParams {
    name: string               // scope name to look up
  }
  output: ScopeLookupResult    // { results: [ScopeEntry] } — context entries only

  Validates the scope name via `validate_scope_name()`. Queries the ScopeRegistry
  (not HandleRegistry). Returns only context targets.
```

**`scope_deregister` — remove a scope registration:**

```
scope_deregister(params: ScopeDeregisterParams) → ScopeDeregisterResult
  input:  ScopeDeregisterParams {
    name: string,              // scope name to deregister
    did:  Identifier           // must match entry owner (verified via transport auth)
  }
  output: ScopeDeregisterResult  // { removed: bool }

  Removes from ScopeRegistry with scope name validation.
  Admin-level scope entry removal is a governance action processed through the context's
  governance engine (§5.9), not through the `scope_deregister` outlet. The governance engine
  can remove any entry regardless of owner, logged as a governance action in the event log.
```

**Resolution flow — two-hop address resolution.** See §22.3.3 for the complete resolution flow. Steps 4-5 use `scope_lookup` on bootstrap context(s) to resolve the scope name to a context ID (the "phone book for namespaces" hop). Step 6 uses `handle_lookup` within the resolved context (the "phone book for participants" hop). The SDK ships Limn's context ID in bootstrap defaults, providing the initial scope registry. Apps can add additional scope registries via configuration.

**Hosting model.** Any context can host scope outlets. A context with scope outlets is not a special type — it is a context that happens to have `scope_register`, `scope_lookup`, and `scope_deregister` in its outlet set. A single context can combine scope outlets with handle outlets, agent outlets, and any other outlets. A context that supports both has two registries: a `ScopeRegistry` for scope-to-context mappings and a `HandleRegistry` for name-to-identifier mappings. These registries are independent — entries in one do not affect the other. For example, Limn's bootstrap context can serve as both a scope registry (mapping scope names to context IDs) and a handle registry (mapping participant names to identifiers) simultaneously, with each backed by its own storage.

**Authorization.** Scope registration follows the same two-tier model as handle registration (§22.3.1): writers (MLS members) process registrations, readers (identity-authenticated) perform lookups. Governance of the hosting context controls who can register scopes. There is no protocol-level verification that the registrant has any relationship to the target context — see ADR-043 Security Considerations for the rationale and threat analysis.

**Event types.** Scope operations produce scope-specific event types in the context event log: `ScopeRegistered { name, context_id, relay_urls, owner_did, entry_id, metadata, timestamp }`, `ScopeUpdated { name, context_id, relay_urls, owner_did, entry_id, metadata, timestamp }`, and `ScopeDeregistered { name, owner_did, entry_id, timestamp }`. Admin removal via governance produces standard governance events (§5.9), not scope event variants. See §22.11.2a for the wire format tables.

**Relay URL validation.** `ScopeTarget.relay_urls` MUST contain at least one valid relay URL. `ScopeTarget.relay_urls` MUST use one of the following schemes: `wss://` or `https://` for production; `ws://` or `http://` are additionally permitted for development and loopback relays. Implementations MUST validate relay URLs at registration time: scheme must be one of `wss://`, `ws://`, `https://`, or `http://`, no control characters, maximum URL length 2048.

**Capacity limits.** `ScopeRegistry` implementations SHOULD enforce a configurable `max_entries` limit (recommended default: 10,000) to prevent resource exhaustion. Registrations that would exceed the limit are rejected with a capacity error. The limit is configurable per hosting context via governance parameters.

**Metadata bounds.** `ScopeMetadata.description` max 1024 characters. `ScopeMetadata.tags` max 20 items, each max 64 characters.

**Instance scope.** Scope registries are **per-context within a single `SCP` instance** (ADR-048), mirroring the handle-registry scoping in §22.3.1. The authoritative `ScopeRegistry` state lives inside each hosting context and is replicated via its event log; the `SCP`-instance-local `ScopeRegistry` is an in-memory materialized view. Two `SCP` instances do not share scope-registry storage. Cross-instance convergence is via the hosting context's event log, not via any process-global registry. This clarification does not change the protocol semantics defined in ADR-043 and §22.3.5; it makes the instance boundary explicit.

## 22.4 Petnames (Local Floor)

Petnames are locally-assigned names for contacts and contexts. They are private, immediate, and require zero infrastructure. Petnames are the resolution floor — the addressing capability that always works regardless of what else is available.

**Format:** Any string the user chooses. Not protocol-scoped, not shareable, not governed.

**Storage:** Identity private state (§3.7). Petnames are personal annotations — the same infrastructure that stores block/mute lists, graph visibility policies, and notes on other identities. New event types for the identity private state event log:

```
PrivateStateEvent:
  | SetPetname          { did: Identifier, name: string }
  | RemovePetname       { did: Identifier }
  | SetContextPetname   { context_id: ContextId, name: string }
  | RemoveContextPetname { context_id: ContextId }
```

Petnames sync across devices via the identity private state event log (§3.7). Set "mom" on your phone, it resolves on your laptop.

**Resolution.** Petnames are the first layer checked in resolution — before any network calls. If a petname matches the input, it returns immediately.

**Disambiguation.** When an unscoped query (`alice`) returns multiple candidates from different resolution paths, the client presents the options to the user. The user's selection auto-creates a petname, resolving future ambiguity for that name permanently (locally). This is the mechanism that makes the multi-namespace system tolerable — you disambiguate once, never again.

**Trust level:** `LocalPetname` — maximum personal trust (the user set it), zero shareability.

**Conflict within petnames.** A user can assign the same petname to multiple identities (two contacts both named "bob", for one). The resolver flags this as ambiguous and presents both. The user can differentiate by editing petnames ("work-bob", "gym-bob"). This is a local UX concern, not a protocol problem.

**Instance scope.** The petname resolution cache is **per-identity within a single `SCP` instance** (ADR-048). The authoritative petname state lives in the identity's private state event log (§3.7) and is not process-global. Two `SCP` instances holding the same identity converge via the identity private state sync protocol (§3.7.2), not via a shared in-process cache. A single `SCP` instance may hold multiple identities; each identity has its own petname view keyed by owning identifier. This clarification codifies existing semantics — the process-global petname cache in pre-ADR-048 implementations was an implementation detail, not a protocol requirement.

### 22.4.1 SDK Surface

```
SCP.PrivateState.write(
  did: myDID,
  event: .setPetname(did: aliceDID, name: "alice")
       | .removePetname(did: aliceDID)
       | .setContextPetname(contextID: recipesContext, name: "recipes")
       | .removeContextPetname(contextID: recipesContext)
)

// Petname lookup (local, instant)
SCP.AddressResolver.resolvePetname(name: "alice") → Identifier?
SCP.AddressResolver.resolveContextPetname(name: "recipes") → ContextId?
```

## 22.5 Attestation-Backed Handles (External Identity Bridge)

Identity attestations (§3.5) already bind external platform handles to identity identifiers — `@alice` on X → `<scp-identifier:alice>`. This binding is cryptographically signed, user-initiated, independently verifiable, and revocable. What's missing is a **reverse-lookup index**: given `@alice` on X, find the identifier.

The addressing layer adds reverse-lookup as a discovery outlet, not a new protocol primitive. When a user creates an identity attestation, the SDK SHOULD (opt-out configurable) register the mapping in one or more contexts with discovery outlets that support attestation indexing.

**Format:** `@<handle>` (unqualified, searches all known platforms).

**Examples:**
```
@alice_cooks                    // search all platforms for "alice_cooks"
@alice_cooks:x                  // search X specifically (platform-qualified)
@alice:github                   // search GitHub specifically
```

The `@handle` prefix is the syntactic marker for attestation-backed handles. The optional `:platform` suffix qualifies the search to a specific platform — the platform identifier is the short name used in attestation metadata (§3.5), not a domain. This avoids all ambiguity with domain handles: `@alice:x` is unambiguously an attestation lookup on platform "x", while `alice@x.com` follows the standard scoped resolution path (domain first, then attestation fallback per §22.2).

### 22.5.1 Attestation Lookup Outlet

A new standard discovery outlet schema for reverse-lookup:

```
attestation_lookup(platform, handle) → results
  input:  {
    platform:    string,          // "x", "github", "mastodon", etc.
    handle:      string           // the platform handle
  }
  output: {
    results: [{
      did:             Identifier,
      attestation_id:  string,
      platform:        string,
      handle:          string,
      verified_via:    string,    // "oauth", "signed_post", "dns"
      last_verified:   timestamp,
      stale:           bool       // per §7.3.6 renewal intervals
    }]
  }
```

Multiple results are possible if multiple identities claim the same platform handle (one legitimate, others potentially fraudulent). The `verified_via` and `last_verified` fields help consumers evaluate freshness and strength. Results marked `stale: true` have not been re-verified within the renewal interval.

### 22.5.2 Auto-Registration

When a user creates an identity attestation (§3.5), the SDK SHOULD register the mapping in known contexts with discovery outlets that support `attestation_lookup`. This is opt-out via configuration. The registration flow:

1. User creates attestation: `SCP.Attestation.create(type: .identityLink, claim: { platform: "x", handle: "@alice_cooks" }, ...)`
2. SDK discovers which known contexts with discovery outlets support `attestation_lookup`.
3. SDK registers the mapping in each via an identity-authenticated request.
4. Writers in the context verify the attestation before recording it.

The context's governance determines what verification is required before a mapping is accepted. A permissive registry might accept any signed attestation. A strict registry might require challenge-verified attestation with recent verification timestamp.

### 22.5.3 Resolution Flow

```
1. Client receives "@alice_cooks" (or "@alice_cooks:x" for platform-qualified)
2. Parse: attestation-backed handle (leading @)
   - If platform-qualified: extract platform from ":x" suffix
   - Otherwise: platform = "*" (search all)
3. Query known contexts with discovery outlets that support attestation_lookup
4. For each: attestation_lookup(platform: platform, handle: "alice_cooks")
5. Merge results, deduplicate by identifier
6. For each result, verify attestation is still valid (not revoked, not stale)
7. Resolve each identifier by replaying its key-event log (03-identity.md 3.10.4)
8. Return results with trust_level: AttestationVerified
```

**Trust level:** `AttestationVerified` — the binding is cryptographically signed by the identity and verified against the external platform. Trust depends on: (a) the attestation being valid and fresh, (b) the external platform identity being legitimate (the platform's problem, not SCP's).

## 22.6 Domain Handles (Web Compatibility Extension)

Domain handles are an optional web on-ramp for human-readable addressing — the same role `.well-known/scp` plays for node discovery (§18.3). They are NOT self-certifying, NOT required, and NOT a protocol pillar. They exist for organizations and individuals who already have domains and want familiar addressing for web audiences.

**Format:** `<name>@<domain>`

**Examples:**
```
alice@example.com
recipes@cooking.example.com
translator@services.example.com
```

### 22.6.1 .well-known/scp Extension

The `.well-known/scp` document format (§18.3.1) is extended with an optional `handles` field:

```json
{
  "version": 1,
  "did": "<the operator's identifier, in the text form 03 §3.1 fixes>",
  "node": "wss://node.example.com/scp/v1",
  "handles": {
    "alice": {
      "type": "identity",
      "did": "<scp-identifier:alice>"
    },
    "recipes": {
      "type": "context",
      "context_id": "a1b2c3d4e5f6...",
      "node": "wss://node.example.com/scp/v1"
    }
  },
  "contexts": [ ... ],
  "node_config": { ... }
}
```

**New field:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `handles` | object | No | Map of local-part → resolution record. Keys are handle local-parts; values are resolution records. |

**Resolution record fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | `"identity"` or `"context"`. |
| `did` | identifier | Conditional | The identifier. Required for `identity` type. |
| `context_id` | string | Conditional | Hex-encoded context ID. Required for `context` type. |
| `node` | string | No | Override node URL for context types. Defaults to document-level `node`. |

**Constraints:**

- Handle keys must match the address format (§22.2): `[a-z0-9._-]`, max 64 chars.
- Only broadcast context IDs may appear in `context` type handles (same privacy constraint as the existing `contexts` field — encrypted context IDs MUST NOT appear, §9.10). Identity handles are unrestricted — identifiers are public by design.
- Domain operators control their namespace. The handles map is managed by whoever controls the domain's `.well-known/scp` file.

### 22.6.2 Resolution Flow

```
1. Client receives "alice@example.com"
2. Parse: local-part = "alice", scope = "example.com" (contains ".")
3. Try domain resolution:
   a. Fetch https://example.com/.well-known/scp
   b. Look up "alice" in the "handles" map
   c. If found: resolve the identifier by replaying its key-event log
      (self-certifying, 09-security-model.md 9.6.1)
      Verify: the service record's SCPNode entries are consistent
      Return AddressResolution with trust_level: DomainVerified
4. If domain resolution fails (no .well-known/scp, or handle not in map):
   a. Extract domain name as potential platform identifier
   b. Query attestation_lookup(platform: inferred, handle: "alice")
   c. If found: return with trust_level: AttestationVerified
5. If both fail: AddressError::NotFound
```

This two-phase resolution eliminates the need for a hardcoded platform list. `alice@example.com` tries the domain first; `alice@x.com` also tries the domain first — if X serves `.well-known/scp` with handles, the domain result wins. If not, attestation fallback catches it. The trust level on the result tells the consumer which path succeeded.

**Security properties.** Same as `.well-known/scp` generally (§18.3.2): NOT self-certifying, depends on HTTPS. The identifier itself is verified by replaying its key-event log, but the binding of a handle to that identifier depends on domain control. An attacker who controls DNS or a certificate authority can serve fraudulent handles, and cannot forge a key-event log that recomputes to the identifier it claims (`09-security-model.md` §9.7.4.2 R2). Clients MUST perform the verification chain before trusting domain handle resolutions.

**Trust level:** `DomainVerified` — the binding is HTTPS-dependent and domain-operator-controlled.

## 22.7 Trust Levels

Every resolution result carries a trust level indicating the strength and source of the handle-to-identifier binding.

```
TrustLevel:
  | DirectExchange              // identifier exchanged out-of-band, verified by the user
  | LocalPetname                // user-assigned, maximum personal trust
  | MultiLayerCorroborated {    // multiple resolution paths agree on the same identifier
      sources: [ResolutionPath] // which paths corroborated
    }
  | DomainVerified              // HTTPS-dependent, domain operator controls binding
  | AttestationVerified         // cryptographically signed, platform-dependent verification
  | DiscoveryContextVerified    // community-governed, context controls binding
```

Trust levels are not strictly ordered — their relative strength is context-dependent. `DomainVerified` is stronger than `DiscoveryContextVerified` in some threat models (established domain with TLS history) and weaker in others (DNS seizure risk). The SDK exposes trust levels to consumers (agents, client UI); consumers decide what's sufficient for their operation.

**`MultiLayerCorroborated`** indicates that multiple resolution paths agree on the same identifier. The `sources` field records which paths corroborated, enabling consumers to evaluate the independence of the corroboration. **Caveat:** corroboration across layers is only as strong as the independence of those layers. An attacker who controls a domain, a context with discovery outlets, and an attestation can fake corroboration across all three cheaply. Consumers SHOULD evaluate the diversity of corroboration sources (e.g., a domain + an attestation from a major platform + an established context is meaningfully harder to fake than a domain + a self-operated context). The SDK SHOULD flag `MultiLayerCorroborated` results where all non-petname sources share a common operator or were registered within a short time window.

**`Ambiguous` is a resolution outcome, not a trust level.** When multiple resolution paths find different identifiers for the same handle, the resolver returns multiple `AddressResolution` results — each with its own trust level — rather than a single result tagged `Ambiguous`. The resolver's return type (`Vec<AddressResolution>`) naturally represents this: a single result means unambiguous resolution; multiple results mean the consumer must disambiguate (§22.8.3).

Each `AddressResolution` also carries a `ResolutionPath` — structured metadata recording which layer resolved the address, what source was used, and when. This is provenance for the resolution itself.

```
ResolutionPath {
  layer:                  "Petname" | "DiscoveryContext" | "Attestation" | "Domain",
  source:                 string,     // context name, domain, platform
  source_id:              string?,    // context ID (hex, for DiscoveryContext layer)
  scope_registry_id:      string?,    // context ID of the scope registry (if two-hop resolution)
  scope_registry_source:  string?,    // human-readable name of the scope registry
  resolved_at:            timestamp,
}
```

## 22.8 Unified Resolution Protocol

The `AddressResolver` is an SDK-level type that implements multi-path resolution. It is not a wire-protocol component — it is standardized SDK behavior that ensures consistent resolution across implementations.

### 22.8.1 Scoped Resolution

When the address includes a scope, the scope determines the resolution path:

- **No `.` in scope** (`alice@cooking-community`): two-hop scope-based resolution (§22.3.5). First, resolve the scope name to a context ID via `scope_lookup` on bootstrap context(s), with the SDK-local scope cache as a fast path. Then resolve the handle within the target context via `handle_lookup`. The SDK queries ALL configured scope registries and returns all results with provenance (each result carries `scope_registry_id` and `scope_registry_source` in its `ResolutionPath`). The first-priority match (per the SDK's bootstrap configuration priority order) is the default, but disagreements across registries are surfaced as warnings to the consumer. This is the secure option — silent disagreement suppression would hide registry compromise or squatting.
- **`.` in scope** (`alice@example.com`): domain-first with attestation fallback (§22.6.2). If the domain serves `.well-known/scp` with the handle, that answer wins with `DomainVerified`. If not, attestation fallback is tried. The result carries its trust level, so the consumer knows which path succeeded.

A scoped resolution whose resolver holds no context for that scope queried no handle registry, so it reports the handle-registry layer under §22.8.2a rather than reporting that a registry answered and held no entry.

### 22.8.2 Unscoped Resolution

When the address has no scope (`alice` or `@alice`), the resolver searches all paths:

```
1. Check local petnames (instant, no network)
   → If found: return immediately with trust_level: LocalPetname

2. In parallel:
   a. Check domain handles for configured domains
   b. Query known contexts with discovery outlets via handle_lookup
   c. Query attestation indexes via attestation_lookup
   Each layer answers with results, or answers LayerUnavailable when this
   deployment reaches no such layer. A layer whose configuration names nothing
   to query — no context with discovery outlets, no domain — is
   LayerUnavailable too, and the resolver records it without issuing a query
   (§22.8.2a)

3. Collect results, deduplicate by identifier. Collect each distinct
   LayerUnavailable once, comparing layer AND reason

4. Evaluate:
   a. No results, a read happened against every consulted layer →
      AddressError::NotFound
   a'. No results, nobody read at least one layer →
      AddressError::LayersUnavailable { address, layers }
   b. One identifier found via single path → return with that path's trust level
   c. One identifier found via multiple paths → return with trust_level:
      MultiLayerCorroborated { sources: [all agreeing paths] }
   d. Multiple identifiers found → return all as separate AddressResolution entries,
      each with its own trust level. Client presents options (§22.8.3)

5. Return AddressResolutionOutcome { resolutions, unavailable_layers } —
   the collected LayerUnavailable entries travel with the results, not only
   with the failures
```

#### 22.8.2a Unread Layers

A resolver MUST distinguish a layer that answered and held no binding from a layer nobody read. A deployment that reaches no `attestation_lookup` outlet (§22.5.1) queries no attestation index, and a deployment that fetches no `.well-known/scp` document (§22.6.1) reads no domain handle map. Reporting zero results for either would tell the caller that no participant registered that handle, which the deployment never established.

**The criterion:** a layer belongs in `unavailable_layers` when this resolution read nothing from that layer, whatever stopped the read. A layer belongs in the results instead when this resolution read the layer and the layer held zero entries.

Two conditions satisfy that criterion, and an implementation MUST record both:

- The querier reaches no such layer. It MUST answer `LayerUnavailable { layer, reason }` and MUST NOT answer an empty result list.
- The resolver's own configuration names nothing to query for that layer: no context for the scope the address carries, no context with discovery outlets at all, or no domain. The resolver MUST record `LayerUnavailable` itself, without issuing a query.

`AddressResolver.resolve` MUST carry every distinct `LayerUnavailable` it collected into `AddressResolutionOutcome.unavailable_layers`, on a resolution that found bindings as well as on one that found none. Two entries are the same entry when they carry the same `layer` AND the same `reason`, so querying one layer once per configured domain yields one entry, while two unmade queries against one layer with different reasons stay as two entries.

A caller reads `unavailable_layers` before acting on the top-ranked entry in `resolutions`. §22.8.2 ranks by trust level, so a caller that cannot see which higher-trust layers went unread cannot tell whether the top-ranked entry is the strongest binding or only the strongest binding somebody looked for.

The two failure modes carry different error codes at the SDK boundary. `SCP-VALID-7091` reports `AddressError::NotFound` — a read happened against every consulted layer, and none held a binding, so the binding is absent. `SCP-VALID-7136` reports `AddressError::LayersUnavailable` — no layer held a binding and nobody read at least one layer, so a capability is absent. A caller retries `SCP-VALID-7136` against a deployment that holds the missing capability; retrying `SCP-VALID-7091` against any deployment returns the same answer.

### 22.8.3 Collision and Disambiguation

**Scoped addresses: no collision within a single registry.** Each scope is its own namespace with its own authority. Within a single scope registry, `cooking-community` has exactly one entry (the `ScopeRegistry` enforces uniqueness). Within a single handle registry, `alice` has exactly one entry. However, across registries, collisions are possible — two different scope registries may map `cooking-community` to different context IDs. These cross-registry collisions are resolved by provenance: each resolution result carries `ResolutionPath` metadata identifying which registry made the claim, and the resolver returns all results for consumer disambiguation.

**Cross-scope: not a collision.** `alice@example.com` and `alice@cooking-community` may be different people. These are different addresses — like `alice@gmail.com` and `alice@yahoo.com` in email. No disambiguation needed.

**Unscoped addresses: the only place collisions occur.** When the resolver searches all paths and finds different identifiers from different sources, it returns multiple `AddressResolution` entries, each with its own trust level. The client presents the options:

> "Did you mean alice@cooking-community (Alice Chen) or alice@example.com (Alice Smith)?"

The user selects one. **The SDK auto-creates a petname** binding `alice` → the selected identifier. Next time the user types `alice`, it resolves instantly via petname. The collision is resolved once, permanently (locally).

The protocol does not prevent name collisions — it surfaces them transparently and resolves them through user choice. This is why it does not need a central namespace or consensus mechanism.

### 22.8.4 Resolution Caching

The SDK caches whole `AddressResolutionOutcome` values locally to avoid redundant network calls. A cache entry holds both `resolutions` and `unavailable_layers`, and a cache hit replays both: an entry that dropped `unavailable_layers` would tell the caller that every layer answered when no layer had. Cache entries are keyed by normalized address string, with per-layer TTLs: petnames are indefinite (user-managed); domain handles follow HTTP caching semantics (~1 hour); context handles are short-lived (~15 minutes); scope entries use ~15 minutes (matching context handles — scope entries are more stable than individual handles but should still be refreshed to detect re-registrations); attestation handles match attestation renewal intervals (§7.3.6). Cache misses trigger fresh resolution. Cache hits with expired TTL trigger background re-resolution (return cached result immediately, verify in background). Cache implementation details are specified in `.docs/scaffold/`.

### 22.8.5 SDK Surface

```
// Parse and resolve any human-readable address
SCP.Address.resolve(
  address: "alice@cooking-community"
) → AddressResolutionOutcome {
      resolutions: [AddressResolution],        // highest trust first
      unavailable_layers: [LayerUnavailable]   // layers nobody read
    }

// Register a handle in a context with discovery outlets
SCP.Address.register(
  handle: "alice",
  scope: discoveryContextID,
  target: .identity(did: myDID)
        | .context(contextID: recipesCtx, relayURLs: [...])
) → { status: "registered" | "conflict", entryID: string? }

// Deregister a handle
SCP.Address.deregister(
  handle: "alice",
  scope: discoveryContextID
) → { removed: bool }

// Set a petname (local, private)
SCP.Address.setPetname(name: "alice", did: aliceDID)
SCP.Address.setContextPetname(name: "recipes", contextID: recipesCtx)

// Scope management — register/lookup/deregister scope-to-context mappings
SCP.Address.registerScope(
  name: "cooking-community",
  scopeRegistry: bootstrapContextID,
  target: ScopeTarget(contextID: cookingCtx, relayURLs: [...]),
  metadata: { description: "Cooking enthusiast community" }?
) → { status: "registered" | "conflict" | "updated", entryID: string? }

SCP.Address.lookupScope(
  name: "cooking-community",
  scopeRegistry: bootstrapContextID?   // optional — queries all configured registries if omitted
) → [ScopeEntry]

SCP.Address.deregisterScope(
  name: "cooking-community",
  scopeRegistry: bootstrapContextID
) → { removed: bool }

// Resolve with explicit scope
SCP.Address.resolveInContext(
  handle: "alice",
  discoveryContext: cookingCommunityID
) → AddressResolutionOutcome
```

The three FFI bridges return that outcome as one JSON object with two keys, `resolutions` and `unavailable_layers`. Both keys are always present; `unavailable_layers` holds an empty array when every consulted layer answered, so a caller parses one shape whatever happened.

## 22.9 Wire Type Extensions

### 22.9.1 scp:// URI: Handle Query Parameter

The existing `scp://` URI format (§18.4) is extended with an optional `handle` query parameter:

```
scp://context/a1b2c3d4e5f6?relay=wss://relay.example.com/scp/v1&handle=recipes@cooking-community
```

The `handle` parameter is advisory — same status as the existing `name` parameter (§18.4.1). It provides a human-readable reference that clients can display and use as a resolution starting point, but the canonical reference remains the `context_id` in the path.

### 22.9.2 Identity Private State Extensions

New event types for the identity private state event log (§3.7):

```
PrivateStateEvent:
  // ... existing events (block, mute, grantGraphVisibility, etc.) ...

  | SetPetname            { did: Identifier, name: string }
  | RemovePetname         { did: Identifier }
  | SetContextPetname     { context_id: ContextId, name: string }
  | RemoveContextPetname  { context_id: ContextId }
```

These events follow the existing identity private state model: append-only event log, commutative operations, Merkle root for integrity, encrypted to the identity's own keys, synced across devices.

## 22.10 Security Analysis

### 22.10.1 Handle Squatting

**Context handles.** Governance determines policy. First-come-first-served is the default. Contexts can require attestation-backed registration (prove you are `@alice` on X before claiming `alice@premium-registry`), admin approval, or other policies. Squatting within a context with discovery outlets is a governance problem for that community.

**Domain handles.** Domain operators control their namespace. Squatting within a domain is the domain operator's problem — identical to email.

**Attestation handles.** Squatting is platform-level (`@alice` on X is X's problem, not SCP's). Within SCP, attestation verification prevents false claims — you must cryptographically prove you control the external identity.

**Petnames.** Cannot be squatted. Local namespace.

### 22.10.2 Handle Spoofing

A malicious actor registers a handle that resembles a legitimate one (homoglyph attack, typosquatting). This is the §5.8 problem: "Spoofing a name is a UI problem for clients to solve."

Protocol defenses:
- **Trust levels** on every resolution result. Clients SHOULD warn on first-contact resolutions and low-trust handles.
- **MultiLayerCorroborated** raises the bar — requires controlling multiple independent resolution sources. But see the caveat in §22.7: corroboration is only as strong as the independence of the sources.
- **The identifier is canonical.** The worst case of spoofing is connecting to the wrong identity. Since MLS encryption is keyed to specific identities (§9.7), messages intended for the legitimate party cannot be read by the spoofed identity.

### 22.10.3 Stale Handles

A handle that previously pointed to one identity now points to another (domain transfer, handle re-registration, revoked attestation).

Protocol defenses:
- **Resolution cache tracks history.** A handle whose target identity changed since last resolution triggers a warning.
- **The identifier is canonical.** If a user has previously communicated with an identity via a handle, the SDK tracks the identifier, not the handle. Handle re-resolution is only needed for new contacts.
- **Attestation freshness.** Attestation-backed handles carry `last_verified` timestamps. Results past the renewal interval are marked `stale: true`.

### 22.10.4 Privacy

**Petnames.** Fully private. Encrypted in identity private state (§3.7). No external visibility.

**Context handles.** Handle registrations are visible to the context (writers see all registrations, readers can query). Handle lookups are identity-authenticated — the context sees who queries what. This is an inherent property of any registry. Registration is opt-in per context, withdrawable via `handle_deregister`.

**Attestation handles.** Attestation existence is public (published for discovery). The reverse-lookup query is a discovery outlet call with the same privacy properties as handle lookups.

**Domain handles.** The domain operator sees all handles and query traffic. HTTPS protects against third-party observation. Same privacy model as any HTTP-based service.

### 22.10.5 Query Surveillance

Context handle lookups and attestation lookups are identity-authenticated outlet calls. This means context writers can observe every lookup — who searched for whom, when, how often. This is a structural property of any registry model and is not unique to SCP, but it bears explicit acknowledgment.

Mitigations:
- **Multiple contexts with discovery outlets.** Users can distribute their lookups across multiple registries, preventing any single registry from seeing the full query pattern.
- **SDK caching.** Resolution caching (§22.8.4) reduces repeat queries to the same context.
- **No query logging mandate.** The protocol does not require contexts with discovery outlets to log queries. Writers process lookups but are not mandated to record them beyond what the event log requires (registrations are logged; reads are not).
- **Privacy-preserving lookup is a future direction.** Techniques like private information retrieval (PIR) or oblivious queries could be layered onto the context outlet interface without protocol changes — the outlet schema is compatible. This is acknowledged as unspecified and not blocking for initial implementation.

## 22.11 Wire Format Tables

This section tabulates the wire format for all discovery and addressing types that cross the network. All types use serde serialization (JSON for outlet call payloads, MessagePack for MLS application messages). An independent implementer MUST implement these types with exactly the field names, types, and semantics shown below.

### 22.11.1 Agent Registration and Search

These types are the outlet call schemas for the standard context outlets defined in §6.2.2B [no such section].

**`AgentSearchParams`** — Input for `agent_search` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `capability_filter` | `Vec<String>` | No | Filter by capability URIs (§9.18.13). Logical AND — all must match. |
| `keywords` | `Vec<String>` | No | Free-text keyword search. Logical OR — any may match. |
| `limit` | `u32` | No | Maximum results to return. Default: 100. |

**`AgentSearchResult`** — Output from `agent_search` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `entries` | `Vec<RegistrationEntry>` | Yes | Matching agent entries. |
| `total_matches` | `u64` | Yes | Total matches (may exceed returned entries if `limit` applied). |

**`AgentRegisterParams`** — Input for `agent_register` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `did` | identifier | Yes | The agent to register. |
| `capabilities` | `Vec<String>` | Yes | Capability URIs the agent supports. |
| `metadata` | `Map<String, Value>` | Yes | Arbitrary metadata (description, tags, etc.). May be empty. |

**`AgentRegisterResult`** — Output from `agent_register` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `registered` | `bool` | Yes | `true` if registration succeeded. |
| `entry_id` | `String` | Yes | Unique identifier for the registration entry. |

**`AgentDeregisterParams`** — Input for `agent_deregister` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `did` | identifier | Yes | Who to deregister. Must match the authenticated requester. |

**`AgentDeregisterResult`** — Output from `agent_deregister` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `removed` | `bool` | Yes | `true` if the entry was found and removed. |

**`RegistrationEntry`** — A single agent registration record.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `did` | identifier | Yes | The registered agent. |
| `capabilities` | `Vec<String>` | Yes | Capability URIs. |
| `metadata` | `Map<String, Value>` | Yes | Registration metadata. |
| `entry_id` | `String` | Yes | Unique entry identifier. |
| `registered_at` | `u64` | Yes | Unix timestamp (seconds) of registration. |

**`RegistrationEvent`** — Tagged enum for registration lifecycle events (event log entries).

| Variant | Tag | Fields | Semantics |
|---------|-----|--------|-----------|
| `Registered` | `"Registered"` | `did: String`, `capabilities: Vec<String>`, `metadata: Map`, `entry_id: String`, `timestamp: u64` | New registration. |
| `Updated` | `"Updated"` | `did: String`, `capabilities: Vec<String>`, `metadata: Map`, `entry_id: String`, `timestamp: u64` | Updated existing registration. |
| `Deregistered` | `"Deregistered"` | `did: String`, `entry_id: String`, `timestamp: u64` | Removed registration. |

**`MembershipTier`** — Enum for context membership levels.

| Variant | Serde Tag | Semantics |
|---------|-----------|-----------|
| `Writer` | `"Writer"` | MLS group member. Can process registrations and writes. |
| `Reader` | `"Reader"` | Identity-authenticated. Can query but not modify. Unbounded membership. |

### 22.11.2 Handle Registration and Lookup

**`HandleRegisterParams`** — Input for `handle_register` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `handle` | `String` | Yes | The local-part to register. Must match `[a-z0-9._-]`, max 64 chars (§9.18.13). |
| `target` | `HandleTarget` | Yes | What the handle resolves to. |
| `metadata` | `HandleMetadata` | No | Optional descriptive metadata. |

**`HandleRegisterResult`** — Output from `handle_register` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `status` | `HandleRegisterStatus` | Yes | Registration outcome. |
| `entry_id` | `String` | No | Present when `status` = `Registered`. Unique entry ID. |

**`HandleRegisterStatus`** — Enum for registration outcomes.

| Variant | Serde Tag | Semantics |
|---------|-----------|-----------|
| `Registered` | `"registered"` | Handle registered successfully. |
| `Conflict` | `"conflict"` | Another identity already holds this handle. |
| `OwnershipMismatch` | `"ownership_mismatch"` | The requester is not the handle owner. |
| `CapacityExceeded` | `"capacity_exceeded"` | Registry is at capacity (default limit: 10,000). |

**`HandleMetadata`** — Optional descriptive metadata for handles.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `description` | `String` | No | Human-readable description. |
| `tags` | `Vec<String>` | No | Categorization tags. |

**`HandleLookupParams`** — Input for `handle_lookup` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `handle` | `String` | Yes | The local-part to look up. |
| `type_filter` | `HandleTypeFilter` | No | Restrict results to identity or context handles. |

**`HandleLookupResult`** — Output from `handle_lookup` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `results` | `Vec<HandleEntry>` | Yes | Matching handle entries. |

**`HandleTypeFilter`** — Enum for filtering handle lookup results.

| Variant | Serde Tag | Semantics |
|---------|-----------|-----------|
| `Identity` | `"identity"` | Only return identity handles. |
| `Context` | `"context"` | Only return context handles. |

**`HandleEntry`** — A resolved handle record.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `handle` | `String` | Yes | The local-part. |
| `target` | `HandleTarget` | Yes | What the handle points to. |
| `owner_did` | identifier | Yes | The handle owner. |
| `registered_at` | `u64` | Yes | Unix timestamp (seconds). |
| `metadata` | `HandleMetadata` | Yes | Descriptive metadata. May have all fields absent. |
| `entry_id` | `String` | Yes | Unique entry identifier. |

**`HandleDeregisterParams`** — Input for `handle_deregister` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `handle` | `String` | Yes | The local-part to deregister. |
| `did` | identifier | Yes | Must match the handle owner. |

**`HandleDeregisterResult`** — Output from `handle_deregister` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `removed` | `bool` | Yes | `true` if the handle was found and removed. |

**`HandleTarget`** — Tagged enum for what a handle resolves to.

| Variant | Tag | Fields | Semantics |
|---------|-----|--------|-----------|
| `Identity` | `"Identity"` | `did: Identifier` | Handle points to an identity. |
| `Context` | `"Context"` | `context_id: String`, `relay_urls: Vec<String>` | Handle points to a context. |

### 22.11.2a Scope Registration and Lookup

Scope outlets use independent structs for all types (see §22.3.5, ADR-043). All scope types below are the wire-level representation.

**`ScopeRegisterParams`** — Input for `scope_register` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `name` | `String` | Yes | Scope name to register. Must match `[a-z0-9-]`, max 64 chars, no leading/trailing hyphens (§22.3.5). |
| `target` | `ScopeTarget` | Yes | Context the scope name resolves to. |
| `metadata` | `ScopeMetadata` | No | Optional descriptive metadata. |

**`ScopeRegisterResult`** — Output from `scope_register` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `status` | `ScopeRegisterStatus` | Yes | Registration outcome. |
| `entry_id` | `String` | No | Present when `status` = `Registered` or `Updated`. Unique entry ID. |

**`ScopeRegisterStatus`** — Enum for scope registration outcomes.

| Variant | Serde Tag | Semantics |
|---------|-----------|-----------|
| `Registered` | `"registered"` | Scope registered successfully. |
| `Conflict` | `"conflict"` | Another identity already holds this scope name. |
| `Updated` | `"updated"` | Same-owner re-registration atomically updated the existing entry (target/metadata changed). |

**`ScopeMetadata`** — Optional descriptive metadata for scopes.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `description` | `String` | No | Human-readable description. Max 1024 characters. |
| `tags` | `Vec<String>` | No | Categorization tags. Max 20 items, each max 64 characters. |

**`ScopeLookupParams`** — Input for `scope_lookup` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `name` | `String` | Yes | Scope name to look up. |

**`ScopeLookupResult`** — Output from `scope_lookup` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `results` | `Vec<ScopeEntry>` | Yes | Matching scope entries. All entries have context targets per ScopeTarget constraints. |

**`ScopeEntry`** — A resolved scope record.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `name` | `String` | Yes | The scope name. |
| `target` | `ScopeTarget` | Yes | Context the scope points to. |
| `owner_did` | identifier | Yes | The scope entry owner. |
| `registered_at` | `u64` | Yes | Unix timestamp (seconds). |
| `metadata` | `ScopeMetadata` | Yes | Descriptive metadata. May have all fields absent. |
| `entry_id` | `String` | Yes | Unique entry identifier. |

**`ScopeDeregisterParams`** — Input for `scope_deregister` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `name` | `String` | Yes | Scope name to deregister. |
| `did` | identifier | Yes | Must match the scope entry owner. |

**`ScopeDeregisterResult`** — Output from `scope_deregister` outlet.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `removed` | `bool` | Yes | `true` if the scope entry was found and removed. |

**`ScopeTarget`** — What a scope name resolves to. Context-only by construction — has no identity variant.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `context_id` | `String` | Yes | Hex-encoded context ID. |
| `relay_urls` | `Vec<String>` | Yes | Relay URLs serving this context. MUST be non-empty. Each URL MUST use `wss://` or `https://` scheme in production (`ws://` and `http://` permitted for development), no control characters, max 2048 characters. |

**`ScopeRegistrationEvent`** — Tagged enum for scope registration lifecycle events (event log entries).

| Variant | Tag | Fields | Semantics |
|---------|-----|--------|-----------|
| `ScopeRegistered` | `"ScopeRegistered"` | `name: String`, `context_id: String`, `relay_urls: Vec<String>`, `owner_did: String`, `entry_id: String`, `metadata: ScopeMetadata`, `timestamp: u64` | New scope registration. |
| `ScopeUpdated` | `"ScopeUpdated"` | `name: String`, `context_id: String`, `relay_urls: Vec<String>`, `owner_did: String`, `entry_id: String`, `metadata: ScopeMetadata`, `timestamp: u64` | Same-owner re-registration updated existing entry. |
| `ScopeDeregistered` | `"ScopeDeregistered"` | `name: String`, `owner_did: String`, `entry_id: String`, `timestamp: u64` | Removed scope registration. |

Admin removal via governance produces standard governance events (§5.9), not `ScopeRegistrationEvent` variants.

### 22.11.3 Address Resolution

**`AddressType`** — Enum for address categories.

| Variant | Serde Tag | Semantics |
|---------|-----------|-----------|
| `Identity` | `"Identity"` | Address resolves to an identity. |
| `Context` | `"Context"` | Address resolves to a context ID + relay URLs. |

**`AddressResolution`** — Tagged enum for resolution results.

| Variant | Tag | Fields | Semantics |
|---------|-----|--------|-----------|
| `Identity` | `"Identity"` | `did: String`, `trust_level: TrustLevel`, `resolution_path: ResolutionPath` | Resolved to an identity. |
| `Context` | `"Context"` | `context_id: String`, `relay_urls: Vec<String>`, `mode: String`, `trust_level: TrustLevel`, `resolution_path: ResolutionPath` | Resolved to a context. `mode` is `"encrypted"` or `"broadcast"`. |

**`AddressResolutionOutcome`** — What one resolution found, plus which layers nobody read. The value `AddressResolver.resolve` returns (§22.8.2a).

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `resolutions` | `Vec<AddressResolution>` | Yes | Bindings the resolution found, sorted by trust rank, highest first. Never empty: resolution returns `NotFound` or `LayersUnavailable` instead of an empty list. |
| `unavailable_layers` | `Vec<LayerUnavailable>` | Yes | Every layer nobody read, each distinct `layer`-and-`reason` pair recorded once (§22.8.2a). One layer appears more than once when two reads against it went unmade for different reasons. Empty when a read happened against every consulted layer. |

**`LayerUnavailable`** — A resolution layer nobody read during this resolution: either the querier reaches no such layer, or the resolver's configuration named nothing to query there.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `layer` | `ResolutionLayer` | Yes | Layer nobody read. |
| `reason` | `String` | Yes | Why nobody read that layer — the outlet this deployment invokes for nobody, the fetch it performs for nothing, or the context or domain its configuration never named. |

**`TrustLevel`** — Tagged enum indicating binding strength. Not strictly ordered (§22.7).

| Variant | Tag | Fields | Semantics |
|---------|-----|--------|-----------|
| `DirectExchange` | `"DirectExchange"` | — | Identifier exchanged out-of-band and verified. Highest personal trust. |
| `LocalPetname` | `"LocalPetname"` | — | User-assigned name. Maximum personal trust, zero shareability. |
| `MultiLayerCorroborated` | `"MultiLayerCorroborated"` | `sources: Vec<ResolutionPath>` | Multiple independent resolution paths agree. |
| `DomainVerified` | `"DomainVerified"` | — | Resolved via `.well-known/scp`. HTTPS-dependent. |
| `AttestationVerified` | `"AttestationVerified"` | — | Resolved via identity attestation. Platform-dependent. |
| `DiscoveryContextVerified` | `"DiscoveryContextVerified"` | — | Resolved via context handle lookup. Community-governed. |

**`ResolutionPath`** — Provenance for the resolution itself.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `layer` | `ResolutionLayer` | Yes | Which resolution layer found the result. |
| `source` | `String` | Yes | Context name, domain, or platform. |
| `source_id` | `String` | No | Context ID (hex) when `layer` = `DiscoveryContext`. |
| `scope_registry_id` | `String` | No | Context ID of the scope registry used for two-hop resolution (§22.3.5). Present when scope lookup was involved. |
| `scope_registry_source` | `String` | No | Human-readable name of the scope registry (e.g., "limn-bootstrap"). Present when `scope_registry_id` is present. |
| `resolved_at` | `u64` | Yes | Unix timestamp (seconds) of resolution. |

**`ResolutionLayer`** — Enum for resolution path layers.

| Variant | Serde Tag | Semantics |
|---------|-----------|-----------|
| `Petname` | `"Petname"` | Local petname store. |
| `DiscoveryContext` | `"DiscoveryContext"` | Context handle lookup. |
| `Attestation` | `"Attestation"` | Attestation-backed reverse lookup. |
| `Domain` | `"Domain"` | `.well-known/scp` domain handle. |
| `MultiLayerCorroborated` | `"MultiLayerCorroborated"` | Multiple layers agreed. |

**`ParsedAddress`** — Tagged enum for parsed human-readable addresses.

| Variant | Tag | Fields | Semantics |
|---------|-----|--------|-----------|
| `DiscoveryHandle` | `"DiscoveryHandle"` | `local_part: String`, `scope: String` | `alice@cooking-community` — scope has no `.` |
| `DomainHandle` | `"DomainHandle"` | `local_part: String`, `domain: String` | `alice@example.com` — scope contains `.` |
| `AttestationHandle` | `"AttestationHandle"` | `handle: String`, `platform: String` | `@alice:x` — leading `@`, optional `:platform` |
| `Unscoped` | `"Unscoped"` | `name: String` | `alice` — bare name, search all layers |

### 22.11.4 Push Notifications

**`PushPlatform`** — Enum for push notification platforms. Tag bytes are used in the signature construction.

| Variant | Serde Tag | Tag Byte | Semantics |
|---------|-----------|----------|-----------|
| `Apns` | `"Apns"` | `0x01` | Apple Push Notification Service. |
| `Fcm` | `"Fcm"` | `0x02` | Firebase Cloud Messaging. |
| `WebPush` | `"WebPush"` | `0x03` | Web Push API (RFC 8030). |

**`PushRegistration`** — Registers a device for push notifications.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `registrant` | `Identifier` | Yes | The registering identity's identifier (`03-identity.md` §3.1), which SCP-308, the key-event data model story of architecture slice S1, implements as the type `Identifier`. |
| `platform` | `PushPlatform` | Yes | Target push platform. |
| `token` | `Vec<u8>` (serde_bytes) | Yes | Platform-specific device token. A `WebPush` token follows the WebPush token encoding below. |
| `routing_ids` | `Vec<[u8; 32]>` | Yes | The routing IDs to receive wake signals for, each a 32-byte routing ID: each context's `context_routing_id` and the device's own `pseudonym_routing_id` (`09-security-model.md` §9.10.4). The message carries no context ID. An empty list is invalid, and the relay rejects it with `4060` PUSH_REGISTRATION_REJECTED. |
| `timestamp` | `u64` | Yes | Unix timestamp (seconds). |
| `signature` | `Vec<u8>` (4,732 bytes) | Yes | Composite signature field (`09-security-model.md` §9.5) — see construction below. |

**Signature construction.** The signature covers the §9.5.1 canonical hash of `"SCP-PUSH-REGISTER-V1:" || BE32(56) || registrant_text || platform_tag (1 byte) || BE32(len(token)) || token || BE32(count(routing_ids)) || routing_ids_encoded || timestamp (8-byte BE u64) || BE32(len(node_url)) || node_url || bridge_target`. `registrant_text` is the 56-byte `scp:` text form of the identifier that `03-identity.md` §3.1 fixes. `BE32(count(routing_ids))` is the number of entries in `routing_ids`, which is the 4-byte big-endian element count §9.5.1 requires before every repeated field. `routing_ids_encoded` is each 32-byte routing ID in list order, with no length prefix, because each element is fixed-length. `node_url` is the `url` (`09-security-model.md` §9.18.2) of the `NodeAddress` the message is published to, which the latest accepted address record (`05-contexts.md` §5.16.5) of the contexts the message lists names (`10-infrastructure-and-self-hosting.md` §10.7.1 step 2); no field of the message carries it. The node verifies against the URL from which it derived the reserved push routing ID the PUBLISH arrived at, so a message signed for a different node URL fails verification and the node rejects it with `4060` PUSH_REGISTRATION_REJECTED. `bridge_target` is the 32-byte `bridge_target` of that `NodeAddress`'s `bridge`, or `SHA-256(0x00)` when the address carries no `bridge` (`09-security-model.md` §9.18.2 **Tier 3 push routing ID**); no field of the message carries it either, and the node verifies against the target from which it derived the routing ID the PUBLISH arrived at. The `PushRegistration` table of `09-security-model.md` §9.5.2 lists the same fields in the same order. Re-registration, and what a node keeps when a registration matches a stored one, follow `10-infrastructure-and-self-hosting.md` §10.7.1.

**WebPush token encoding.** When `platform` is `WebPush`, `token` holds the browser's `PushSubscription` in one canonical encoding, `BE32(len(endpoint)) || endpoint || p256dh || auth`:
- `endpoint` is the subscription's push resource URL (RFC 8030 §5), the string `PushSubscription.endpoint` returns, as UTF-8 bytes behind the 4-byte big-endian length prefix of `09-security-model.md` §9.5.1. Its scheme is `https`, its bytes are printable ASCII (`0x21`–`0x7E`), it carries no userinfo and no fragment, and it is 1 to 2,048 bytes long, the WebPush endpoint cap of `09-security-model.md` §9.18.13. The endpoint equals its own serialization under the WHATWG URL Standard: running the URL parser on the endpoint and the URL serializer on the result yields the endpoint's bytes unchanged. A browser's `PushSubscription.endpoint` already returns that serialization, and the rule gives one push resource one spelling, so one subscription makes one token.
- `p256dh` is the subscription's P-256 ECDH public key (RFC 8291 §2.1, §3.1), the value `PushSubscription.getKey("p256dh")` returns, as the 65-byte SEC1 uncompressed point `0x04 || X || Y`, with no length prefix.
- `auth` is the subscription's 16-byte authentication secret (RFC 8291 §3.2), the value `PushSubscription.getKey("auth")` returns, with no length prefix.

A WebPush token is therefore `4 + len(endpoint) + 81` bytes, at most 2,133. The node rejects a WebPush `PushRegistration` with `4060` PUSH_REGISTRATION_REJECTED when its `token` fails any of these checks: the length prefix exceeds 2,048 or the bytes that follow it; bytes remain after `auth`; the endpoint breaks a rule above or the endpoint refusal rule of ADR-004; `p256dh` does not begin with `0x04` or is not a point on P-256 (RFC 8291 §7); or the token is shorter than the encoding. One subscription has one encoding, so it makes one registration key (`10-infrastructure-and-self-hosting.md` §10.7.1 step 4), and a `PushDeregistration` for it carries the same token bytes its registration carried. Vector 59 of `25-test-vectors.md` §25.30 pins one token.

**`PushDeregistration`** — Removes push notification registration.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `registrant` | `Identifier` | Yes | The deregistering identity's identifier (`03-identity.md` §3.1), which SCP-308, the key-event data model story of architecture slice S1, implements as the type `Identifier`. |
| `platform` | `PushPlatform` | Yes | Platform to deregister from. |
| `token` | `Vec<u8>` (serde_bytes) | Yes | The device token whose registration is removed. With `registrant` and `platform` it names one registration key (`10-infrastructure-and-self-hosting.md` §10.7.1), so deregistering one device leaves the identity's other devices registered. |
| `timestamp` | `u64` | Yes | Unix timestamp (seconds). |
| `signature` | `Vec<u8>` (4,732 bytes) | Yes | Composite signature field (`09-security-model.md` §9.5) — see construction below. |

**Signature construction.** The signature covers the §9.5.1 canonical hash of `"SCP-PUSH-DEREGISTER-V1:" || BE32(56) || registrant_text || platform_tag (1 byte) || BE32(len(token)) || token || timestamp (8-byte BE u64) || BE32(len(node_url)) || node_url || bridge_target`, where `node_url` and `bridge_target` are the values that `PushRegistration` defines and the node verifies against its URL and target in the same way, rejecting a deregistration signed for a different node URL or target with `4060`. The `PushDeregistration` table of `09-security-model.md` §9.5.2 lists the same fields in the same order. The two domain separators differ, so a registration signature never verifies as a deregistration signature, and a deregistration signature never verifies as a registration signature.

### 22.11.5 Petname Events (Identity Private State)

These events are appended to the identity private state event log (§3.7). They are encrypted to the identity's own keys and synced across devices.

**`PetnameEvent`** — Tagged enum for petname lifecycle.

| Variant | Tag | Fields | Semantics |
|---------|-----|--------|-----------|
| `SetPetname` | `"SetPetname"` | `did: Identifier`, `name: String` | Assign a local name to an identity. |
| `RemovePetname` | `"RemovePetname"` | `did: Identifier` | Remove an identity's local name. |
| `SetContextPetname` | `"SetContextPetname"` | `context_id: String`, `name: String` | Assign a local name to a context. |
| `RemoveContextPetname` | `"RemoveContextPetname"` | `context_id: String` | Remove a context's local name. |

### 22.11.6 Capability and Context Discovery

**`CapabilityEntry`** — A resolved identity's capabilities.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `did` | identifier | Yes | The capability holder. |
| `capabilities` | `Vec<String>` | Yes | The self-asserted capability URIs of the identity's service record. |
| `service_endpoints` | `Vec<String>` | Yes | The endpoint URLs the identity's service record carries. |
| `resolved_at` | `u64` | Yes | Unix timestamp (seconds) at which the service record resolved. |

**`ContextDiscoveryResult`** — A discovered broadcast context.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `context_id` | `String` | Yes | Hex-encoded context ID. |
| `relay_urls` | `Vec<String>` | Yes | Relay URLs serving this context. |
| `publisher_did` | identifier | Yes | Who published the context. |
| `discovery_source` | `ContextDiscoverySource` | Yes | How the context was discovered. |
| `mode` | `String` | Yes | Context mode: `"broadcast"`. |
| `metadata_summary` | `Map<String, Value>` | Yes | Subset of context metadata visible pre-join. |

**`ContextDiscoverySource`** — Tagged enum for how a context was discovered.

| Variant | Tag | Fields | Semantics |
|---------|-----|--------|-----------|
| `ServiceRecord` | `"service_record"` | — | Found via the `SCPBroadcastContext` entry of the publisher's service record. |
| `WellKnown` | `"well_known"` | — | Found via `.well-known/scp` on a domain. |
| `HandleRegistry` | `"handle_registry"` | `context_id: String` | Found via search in a context with discovery outlets. |
| `ContextUri` | `"context_uri"` | — | Found via `scp://` URI. |

**`BootstrapConfig`** — Client bootstrap discovery configuration. See §22.13 for the two-context bootstrap governance model.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `default_contexts` | `Vec<BootstrapContextEntry>` | Yes | SDK default bootstrap contexts with creator verification. Replaces the former `default_context_ids: Vec<String>`. |
| `auto_query_on_identity_creation` | `bool` | Yes | Whether to auto-query contexts with discovery outlets on first identity creation. |
| `custom_contexts` | `Vec<BootstrapContextEntry>` | Yes | User-added contexts with creator verification. May be empty. Replaces the former `custom_context_ids: Vec<String>`. |
| `fallback_to_did_resolution` | `bool` | Yes | Whether to fall back to reading capability URIs from the identity's service record. |

**`BootstrapContextEntry`** — A bootstrap context with an expected creator for post-join verification. The `expected_creator_did` field enables the SDK to verify that the context it joined was actually created by the expected operator, defending against context ID substitution attacks (§22.13.2).

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `context_id` | `String` | Yes | The bootstrap context's ID (hex-encoded). |
| `expected_creator_did` | identifier | Yes | The expected context creator. SDK MUST verify this matches the actual context creator after joining (§22.13.2). |

**`DiscoveryBootstrap` — SUPERSEDED.** The `DiscoveryBootstrap` struct (a simple `{ default_context_ids: Vec<ContextId> }`) is superseded by `BootstrapConfig`. `DiscoveryBootstrap` predates the two-context bootstrap model and lacks creator verification, custom context support, auto-query configuration, and fallback policy. New code MUST use `BootstrapConfig` with `BootstrapContextEntry` entries. `DiscoveryBootstrap` remains in the codebase only for backward compatibility and SHOULD be removed when all consumers have migrated to `BootstrapConfig`.

**`DiscoveryQuery`** — Parameters for multi-source discovery search.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `capability_filter` | `Vec<String>` | No | Filter by capability URIs. Logical AND. |
| `keywords` | `Vec<String>` | No | Free-text keywords. Logical OR. |
| `min_history` | `u64` | No | Minimum participation history (seconds) required. |

**`DiscoveryResult`** — Aggregated discovery search results.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `entries` | `Vec<DiscoveryResultEntry>` | Yes | Matching entries across all queried sources. |
| `sources` | `Vec<String>` | Yes | Context IDs that were queried. |

**`DiscoveryResultEntry`** — A single discovery result.

| Field | Type | Required | Semantics |
|-------|------|----------|-----------|
| `did` | identifier | Yes | The discovered agent. |
| `capabilities` | `Vec<String>` | Yes | Capability URIs. |
| `participation_summary` | `Map<String, Value>` | Yes | Participation profile summary. |
| `provenance` | `DataProvenance` | Yes | Provenance metadata (§24). |
| `relevance_score` | `f64` | Yes | Relevance score (0.0 to 1.0). |

### 22.11.7 Standard Outlet Names

The following outlet names are normative — independent implementations MUST use exactly these names for interoperability:

| Outlet Name | Direction | Spec Reference |
|-----------|-----------|----------------|
| `agent_search` | Reader (identity-authenticated query) | §6.2.2B [no such section] |
| `agent_register` | Writer (MLS member write) | §6.2.2B [no such section] |
| `agent_deregister` | Writer (MLS member write) | §6.2.2B [no such section] |
| `handle_register` | Writer (MLS member write) | §22.3.1 |
| `handle_lookup` | Reader (identity-authenticated query) | §22.3.1 |
| `handle_deregister` | Writer (MLS member write) | §22.3.1 |
| `attestation_lookup` | Reader (identity-authenticated query) | §22.5.1 |
| `scope_register` | Writer (MLS member write) | §22.3.5 |
| `scope_lookup` | Reader (identity-authenticated query) | §22.3.5 |
| `scope_deregister` | Writer (MLS member write) | §22.3.5 |

### 22.11.8 Service-Record Entry Types

The entry types `18-addressability-and-deployment.md` §18.2.2 enumerates; the three the addressing layer reads are:

| Entry Type | Semantics | Spec Reference |
|--------------|-----------|----------------|
| `SCPCapabilities` | Self-asserted agent capability URIs | §6.2.2A [no such section] |
| `SCPBroadcastContext` | Broadcast context advertisement | §5.14 |
| `SCPNode` | URL of one node that holds the identity's public records | §18.2.1 |

## 22.12 Phase Integration

Phase assignments for addressing components are tracked in `.docs/architecture.md` alongside all other build phase allocations. Summary: address format types, petname storage, `.well-known/scp` handles extension, and URI handle parameter land in Phase 2 (extending existing types, no external dependencies). Context handle outlets, attestation lookup, `AddressResolver`, and the handle-registry template land in Phase 3 (dependent on context and attestation infrastructure). Scope outlets (`scope_register`, `scope_lookup`, `scope_deregister`), `ScopeRegistry`, and `validate_scope_name` land in Phase 4 (ADR-043, dependent on handle outlets from Phase 3). `BootstrapContextEntry`, `BootstrapConfig` field migration, and the `evaluate_sybil_resistance` endorsement-independence wiring (§22.13) also land in Phase 4, as the bootstrap contexts serve as scope registries and depend on the scope outlet infrastructure.

## 22.13 Bootstrap Context Governance

The SDK ships with two bootstrap contexts that serve as the initial scope registries and handle registries for the SCP network. Both are standard SCP contexts — no special type, no special template, no protocol-level privileges. They use the existing `scp:template/handle-registry` template (§22.3.4) with different admission policies. If both bootstrap contexts are removed from a client's configuration, scoped resolution (`alice@cooking-community`) stops working, but everything else — direct identity resolution, petnames, domain handles, attestation handles, context creation, MLS encryption — continues to function.

### 22.13.1 Two Bootstrap Contexts

**Verified Context.** Limn-operated. Uses the existing `scp:template/handle-registry` template. Admission is governed by `ContextSybilPolicy::high_trust()` (§9.3) with endorsement independence enabled (§22.13.3). Hosts scope outlets (`scope_register`, `scope_lookup`, `scope_deregister`), handle outlets (`handle_register`, `handle_lookup`, `handle_deregister`), and agent outlets (`agent_search`, `agent_register`, `agent_deregister`). Intended for verified identities with established trust signals — multiple attestation types, significant participation history, and independent endorsements. The higher admission bar makes this the authoritative scope registry for the network.

**Community Context.** Operator-independent — any sufficiently trusted identity can operate it. Uses the existing `scp:template/handle-registry` template. Admission is governed by `ContextSybilPolicy::standard()` (§9.3). Hosts the same outlet set as the Verified context: scope outlets, handle outlets, and agent outlets. Lower barrier to entry — requires at least one trust signal category with some history but does not require the depth demanded by the Verified context. Provides a namespace for communities, experiments, and identities that have not yet accumulated sufficient trust signals for the Verified context.

**Why two, not one.** A single bootstrap context creates a single point of governance: either the admission bar is high enough for trust (excluding newcomers from resolution) or low enough for inclusion (diluting trust signals). Two contexts resolve this tension. The Verified context provides high-trust resolution; the Community context provides inclusive resolution. Consumers see the trust level on every resolution result (`DiscoveryContextVerified` with provenance identifying which bootstrap context resolved it) and can make their own decisions. Applications that require high trust can filter for Verified-context results; applications optimizing for reach can accept either.

**Distinguishing Verified from Community results.** Both bootstrap contexts produce `DiscoveryContextVerified` resolution results — the trust level variant is the same for both. Consumers distinguish them via the resolving context's ID in `ResolutionPath` provenance metadata — compare `resolution_path.source_id` (direct handle lookup) or `resolution_path.scope_registry_id` (two-hop scope resolution) against the `BootstrapContextEntry` values in the SDK's `BootstrapConfig`. A match against the Verified context's ID indicates a Verified-context result; a match against the Community context's ID indicates a Community-context result. A match against a `default_contexts` entry with the Verified context's ID indicates a Verified-context result; a match against the Community context's ID indicates a Community-context result. The distinction is in provenance, not in the `TrustLevel` variant.

**Both are standard SCP contexts.** They are not special-cased in the protocol. They use the same `scp:template/handle-registry` template, the same scope outlets, the same handle outlets, the same governance engine, and the same event log as any other context with discovery outlets. Their only distinction is their configuration: which `ContextSybilPolicy` governs admission and whether endorsement independence is enabled. A third-party could stand up an additional bootstrap context with its own policy and add it to clients' `BootstrapConfig` via `custom_contexts` — the protocol supports this by design.

### 22.13.2 BootstrapContextEntry and Creator Verification

The `BootstrapConfig` wire format (§22.11.6) uses `BootstrapContextEntry` instead of bare context ID strings. Each entry pairs a `context_id` with an `expected_creator_did`:

```
BootstrapContextEntry {
  context_id:           ContextId,      // hex-encoded context ID
  expected_creator_did: Identifier      // the expected context creator
}
```

`ContextId` is a wire-format `String` value, and an identifier's own wire form waits on `09-security-model.md` §9.7.4.2 R13.

**Post-join verification.** After the SDK joins a bootstrap context via MLS group join, it MUST verify that the context's creator matches the `expected_creator_did` from the `BootstrapContextEntry`. The creator is available from the context's event log (the first event in any context is the creation event, which the creator signed). If the creator does not match, the SDK MUST leave the context and treat the entry as failed — the context may have been substituted by an attacker.

**Threat model.** Without creator verification, an attacker who can influence bootstrap configuration (e.g., via a compromised SDK distribution or a man-in-the-middle on configuration delivery) could substitute a legitimate bootstrap context ID with an attacker-controlled context. The attacker's context would serve malicious scope and handle mappings — resolving `alice@cooking-community` to an attacker-controlled identity. The `expected_creator_did` field makes this attack detectable: the attacker would need to forge the context creator's signature on the creation event, which requires the creator's private key.

**Threat model limitation.** Creator verification defends against context ID substitution by external attackers. It does not defend against a compromised or malicious operator. Protection against operator misbehavior relies on governance, event log auditability, and the ability to remove a bootstrap context from `BootstrapConfig`.

**Migration from bare context IDs.** The former `default_context_ids: Vec<String>` and `custom_context_ids: Vec<String>` fields in `BootstrapConfig` are replaced by `default_contexts: Vec<BootstrapContextEntry>` and `custom_contexts: Vec<BootstrapContextEntry>` respectively. This is a breaking wire format change. The `DiscoveryBootstrap` struct (§22.11.6) is superseded entirely — it predates `BootstrapConfig` and lacks all post-§22.3.5 features.

### 22.13.3 Sybil Endorsement Independence

The Verified bootstrap context requires endorsement independence checking as part of its `ContextSybilPolicy::high_trust()` admission policy. This is a normative requirement. The existing `evaluate_sybil_resistance` does not currently call `check_threshold_attestation` for endorsement independence. Implementations MUST add this wiring. §9.3 already describes independent endorsements as a trust signal, and the `check_threshold_attestation` function (ADR-017 acceptance criterion 7) already implements pairwise independence scoring via `ThresholdRequirement` — the missing piece is the integration point.

**What endorsement independence means.** When evaluating whether an identity meets the `high_trust()` admission threshold, the endorsements signal category requires that endorsing identities are independently trustworthy — not colluding. `check_threshold_attestation` computes a pairwise independence score for all endorsers by counting shared context memberships and mutual endorsements as independence penalties (`ThresholdRequirement.shared_context_penalty`, `ThresholdRequirement.mutual_endorsement_penalty`). The average pairwise independence must meet `ThresholdRequirement.independence_threshold`. This prevents a Sybil operator from creating a ring of mutually-endorsing identities to pass endorsement requirements.

**Wiring into `evaluate_sybil_resistance`.** The `evaluate_sybil_resistance` function (§9.3) currently checks signal breadth, weighted strength, per-category requirements, and device attestation. For the Verified bootstrap context, the admission flow MUST additionally invoke `check_threshold_attestation` on the Endorsements signal category when the policy requires endorsements. Specifically:

1. If the `ContextSybilPolicy` includes a `RequiredSignal` for `TrustSignalCategory::Endorsement`, the admission evaluator MUST:
   a. Collect the endorsing identities from the candidate's endorsement attestations.
   b. Gather the `AttestorInfo` for each endorser (shared contexts, mutual endorsements).
   c. Call `check_threshold_attestation` with the policy's `ThresholdRequirement`.
   d. Reject admission if the independence threshold is not met.

2. The `RequiredSignal` struct MUST be extended with an optional `threshold_requirement: Option<ThresholdRequirement>` field. When present and the signal category is `Endorsement`, the admission evaluator uses this `ThresholdRequirement` for the `check_threshold_attestation` call. The `ContextSybilPolicy::high_trust()` preset SHOULD include an endorsement `RequiredSignal` with `threshold_requirement: Some(ThresholdRequirement { independence_threshold: 0.5, ..default() })`.

> Note: `ThresholdRequirement` contains `f64` fields and cannot derive `Eq`. Adding this field requires removing `Eq` from `RequiredSignal` (and transitively from `ContextSybilPolicy`). Implementers SHOULD prefer removing the `Eq` derive, as `ContextSybilPolicy` comparison is not used in protocol-critical paths.

**The Community context does not require endorsement independence.** `ContextSybilPolicy::standard()` has a lower bar — at least one signal category with some strength. It does not mandate endorsements and does not invoke independence checking. This is intentional: the Community context trades admission rigor for inclusion.

**Relationship to §9.3.** This section does not introduce new trust signals, new evaluation functions, or new policy types. It documents the required wiring between existing components: `ContextSybilPolicy::high_trust()` requires endorsements, endorsement evaluation requires `check_threshold_attestation`, and `check_threshold_attestation` enforces independence via `ThresholdRequirement`. The Verified bootstrap context is the canonical use case where this full pipeline is exercised.
