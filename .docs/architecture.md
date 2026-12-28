# SCP System Architecture — Build Document

**Date:** March 9, 2026
**Status:** Buildable design — this document is the engineering blueprint
**Prerequisite reading:** specs/ (protocol design), sketch.md (API surfaces), planning-sessions/planning-session-04.md + planning-sessions/planning-session-06.md (technology decisions + resolved open questions)

---

## 1. System Architecture

### 1.1 High-Level Component Map

```
┌────────────────────────────────────────────────────────────────────┐
│                                                                    │
│  APPLICATIONS                                                      │
│                                                                    │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────────────┐  │
│  │ App      │  │ 3rd-party│  │ Agent    │  │ Generated apps   │  │
│  │ Layer    │  │ apps     │  │ scripts  │  │ (LLM-built)      │  │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────────────┘  │
│       │              │              │              │                │
│  ═════╪══════════════╪══════════════╪══════════════╪════════════   │
│       │              │              │              │                │
│  ┌────┴──────────────┴──────────────┴──────────────┴────────────┐  │
│  │                                                               │  │
│  │                    SCP SDK                                    │  │
│  │                                                               │  │
│  │  ┌─────────────────────────────────────────────────────────┐ │  │
│  │  │  PUBLIC API LAYER (60+ methods)                          │ │  │
│  │  │                                                         │ │  │
│  │  │  Language bindings:                                     │ │  │
│  │  │  • Python (PyO3)  — agent ecosystem                    │ │  │
│  │  │  • Swift (UniFFI) — iOS/macOS                          │ │  │
│  │  │  • TypeScript (napi-rs) — Node/Bun; browser=remote     │ │  │
│  │  │  • Kotlin (UniFFI) — Android                           │ │  │
│  │  │  • Rust (native)  — direct                             │ │  │
│  │  └──────────────────────┬──────────────────────────────────┘ │  │
│  │                         │                                     │  │
│  │  ┌──────────────────────┴──────────────────────────────────┐ │  │
│  │  │  PROTOCOL ENGINE (Rust)                                 │ │  │
│  │  │                                                         │ │  │
│  │  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌───────────┐ │ │  │
│  │  │  │ Context  │ │ Identity │ │ Trust    │ │ Discovery │ │ │  │
│  │  │  │ Manager  │ │ Manager  │ │ Engine   │ │ Engine    │ │ │  │
│  │  │  └────┬─────┘ └────┬─────┘ └────┬─────┘ └─────┬─────┘ │ │  │
│  │  │       │             │             │              │       │ │  │
│  │  │  ┌────┴─────────────┴─────────────┴──────────────┴────┐ │ │  │
│  │  │  │  CRYPTO LAYER                                       │ │ │  │
│  │  │  │  MLS (OpenMLS) │ UCAN (native)  │ Merkle trees    │ │ │  │
│  │  │  └────────────────────────┬────────────────────────────┘ │ │  │
│  │  └──────────────────────────┼──────────────────────────────┘ │  │
│  │                              │                                │  │
│  │  ┌──────────────────────────┼──────────────────────────────┐ │  │
│  │  │  ADAPTER LAYER           │                               │ │  │
│  │  │                          │                               │ │  │
│  │  │  ┌──────────┐ ┌─────────┴┐ ┌──────────┐               │ │  │
│  │  │  │Transport │ │ Platform │ │ MCP      │               │ │  │
│  │  │  │          │ │          │ │          │               │ │  │
│  │  │  │ • SCP    │ │ • Keys   │ │ • Server │               │ │  │
│  │  │  │   native │ │ • Attest  │ │ • Client │               │ │  │
│  │  │  │ • Nostr  │ │ • Push   │ │          │               │ │  │
│  │  │  │ • Matrix │ │ • Storage│ │          │               │ │  │
│  │  │  │ • Hyper* │ │          │ │          │               │ │  │
│  │  │  │ • libp2p │ │          │ │          │               │ │  │
│  │  │  │ • WS/RTC │ │          │ │          │               │ │  │
│  │  │  │ • +more  │ │          │ │          │               │ │  │
│  │  │  └──────────┘ └──────────┘ └──────────┘               │ │  │
│  │  └──────────────────────────────────────────────────────────┘ │  │
│  └───────────────────────────────────────────────────────────────┘  │
│                                                                    │
│  ┌────────────────────────────────────────────────────────────┐    │
│  │  INFRASTRUCTURE (not owned — existing)                      │    │
│  │                                                             │    │
│  │  SCP relays │ Nostr relays │ APNs/FCM                     │    │
│  │  Hyperswarm │ libp2p nodes │ Matrix homeservers             │    │
│  └────────────────────────────────────────────────────────────┘    │
│                                                                    │
└────────────────────────────────────────────────────────────────────┘
```

### 1.2 Data Flow: Message Lifecycle

A message from Alice to Bob in a shared context. Security checkpoints (§9) are annotated with 🔒.

```
Alice's app
    │
    ▼
SDK Public API: agent.send("hello")
    │
    ▼
Context Manager: validate membership, check role capabilities
    │
    ▼
UCAN Validator: verify capability token (scp:ctx:{id}/messages → write)
    │                 🔒 UCAN nonce uniqueness check (§9.5)
    ▼
Sequence Manager: assign SCP sequence number (per-sender monotonic)
    │                 🔒 Sequence continuity for suppression detection (§9.8.5)
    ▼
Event Log: append event, compute Merkle proof
    │
    ▼
Provenance Tagger: attach provenance metadata for cross-context data
    │
    ▼
Inner Envelope Builder: sign inside encrypted payload
    │  Sign: ML-DSA-87 + ECDSA P-384 over (context_id || sender_did || epoch ||
    │         generation || sequence || timestamp || payload_hash)
    │           🔒 Composite inner signature — member-only verifiable (§9.8.1)
    │           🔒 Timestamp for replay bounds (§9.8.2)
    ▼
Sender-Side Key Encrypt: AES-256-GCM with Alice's sender key (§9.16)
    │           🔒 Selective readability — blocked parties see opaque ciphertext
    ▼
Bucket Padding: pad to next boundary (256B/1KB/4KB/16KB/64KB/256KB)
    │           🔒 Fixed bucket sizes prevent message size analysis (§9.10.3)
    ▼
MLS Encrypt: encrypt with context group key (current epoch)
    │           🔒 Forward secrecy: old epoch keys already deleted (§9.7.2)
    │           🔒 MLS membership_tag HMAC — inner authentication (§9.8.1)
    │           🔒 MLS generation number assigned — replay prevention (§9.8.2)
    ▼
Outer Envelope Builder: minimal envelope — NO signature
    │  routing_id: per-context pseudonym (§9.10.4)
    │  recipient_hint: recipient's pseudonym or "*" for broadcast
    │  ttl: seconds until relay deletes blob
    │  blob: the encrypted payload
    ▼
Transport Adapter: publish to 3+ relays
    │           🔒 TLS 1.3 to all relays (§9.13)
    │           🔒 Multi-relay publishing for suppression resistance (§9.9.2)
    ▼
═══════════════════ NETWORK ═══════════════════
    │
    ▼
Relay: stores opaque blob (cannot read content, cannot verify sender)
    │           🔒 Relay threat model: can drop/delay/replay, cannot forge/decrypt (§9.9.1)
    ▼
Bob's Transport Adapter: receives via relay subscription (TLS 1.3)
    │
    ▼
Outer Envelope Parser: extract routing_id, look up context
    │
    ▼
Deduplication: check hash cache + sequence + timestamp bounds
    │           🔒 Three-layer replay prevention (§9.8.2):
    │             • Hash dedup: SHA256 of encrypted blob, 10K sliding window
    │             • Sequence: per-sender expected-next tracking (after decrypt)
    │             • Timestamp: 5-min future bound, monotonic per-sender (after decrypt)
    ▼
MLS Decrypt: decrypt with Bob's leaf key in the group tree
    │           🔒 MLS membership_tag verification — sender is group member (§9.8.1)
    │           🔒 MLS generation number check — reject within-epoch replays (§9.8.2)
    ▼
Bucket Unpad: strip padding to recover plaintext size
    │
    ▼
Sender-Side Key Decrypt: AES-256-GCM with sender's cached key (§9.16)
    │
    ▼
Inner Envelope Verify: verify composite signature over payload
    │           🔒 Composite inner signature — reject forged envelopes (§9.8.1)
    ▼
UCAN Validator: verify sender's capability token
    │           🔒 UCAN signature chain + nonce validation (§9.5)
    ▼
Event Log: append to local log, verify Merkle consistency
    │           🔒 Periodic consistency checkpoint comparison (§9.9.3)
    ▼
Context Manager: deliver to context, check provenance
    │
    ▼
SDK Public API: callback/stream delivers "hello" to Bob's app
```

**Security checkpoint count:** 14 independent verification steps protect each message in Encrypted mode. The two most critical are the inner composite signature and MLS membership_tag — two independent integrity checks (identity key and MLS epoch secrets), both inside encryption, both member-only verifiable. Relays see only opaque blobs and cannot verify, forge, or inspect any message content or metadata.

**Broadcast mode (§5.14):** The message lifecycle differs — MLS Encrypt/Decrypt steps are replaced by per-author AES-256-GCM broadcast key encryption. There is no MLS membership_tag (authentication is signature-only via the composite signature). The routing_id is publicly derived as SHA-256(context_id) rather than HKDF-derived. Author identity is visible in the outer envelope (authors are public figures in broadcast contexts). See §5.14.5 for the BroadcastEnvelope format and send/receive paths.

### 1.3 Data Flow: MCP Integration

```
┌─────────────────────────────────────────────────────────────┐
│  LOCAL DEVICE                                                │
│                                                              │
│  ┌───────────────┐                                          │
│  │  AI Model     │   "Call context_a/guide_assistant        │
│  │  (Claude,     │    with query='butter substitute'"       │
│  │   GPT, etc.)  │                                          │
│  └──────┬────────┘                                          │
│         │ MCP JSON-RPC                                       │
│         ▼                                                    │
│  ┌──────────────────────────────────────────────────┐       │
│  │  SCP MCP Adapter (acts as MCP server)             │       │
│  │                                                    │       │
│  │  mcp.tools.list() → only tools this agent can use │       │
│  │  mcp.tools.call() → route to SCP context + tool   │       │
│  │                                                    │       │
│  │  Invisible to model:                               │       │
│  │  • Identity authentication                         │       │
│  │  • UCAN capability validation                      │       │
│  │  • MLS encryption                                  │       │
│  │  • Transport routing                               │       │
│  │  • Provenance attachment                           │       │
│  └──────┬───────────────────────────────────────────┘       │
│         │ SCP protocol                                       │
│         ▼                                                    │
│  ┌──────────────────────────────────────────────────┐       │
│  │  SCP SDK (Protocol Engine)                        │       │
│  └──────┬───────────────────────────────────────────┘       │
│         │                                                    │
└─────────┼────────────────────────────────────────────────────┘
          │ encrypted envelopes
          ▼
    SCP relays / transport
```

The model never knows SCP exists. It sees MCP tools namespaced by context. The MCP adapter handles the translation. This means every existing MCP-compatible model is already compatible with SCP — zero integration work on the model side.

### 1.4 WebMCP + UCP Integration Points

```
Browser-based SCP agent
         │
         ├──── WebMCP (navigator.modelContext)
         │     Websites expose structured tools to the agent.
         │     SCP wraps these with provenance: "tool from example.com,
         │     invoked in context X, by agent Y"
         │
         ├──── UCP (Universal Commerce Protocol)
         │     Agent transacts on behalf of human.
         │     SCP provides: identity, trust evaluation of merchant,
         │     capability ceiling (spending limits), audit trail (event log)
         │
         └──── MCP (local tools)
               Agent uses local tools via MCP.
               SCP provides: same identity, trust, audit.
```

SCP doesn't implement MCP, WebMCP, or UCP. It wraps them with identity, trust, and accountability. An agent using UCP to buy something does so with an SCP identity, under UCAN capability constraints (spending limit), and the transaction is recorded in the context event log.

---

## 2. SDK Internal Architecture

### 2.1 Crate Structure (Rust)

```
scp/
├── crates/
│   ├── scp-protocol/          # Pure sync protocol types (no tokio, compiles for wasm32)
│   │   ├── context/           # Context types, params, roles, governance, membership
│   │   ├── identity/          # Block list, attestation types
│   │   ├── trust/             # 4-layer trust evaluation, behavioral records
│   │   ├── discovery/         # Discovery types, scope, handles
│   │   ├── crypto/            # UCAN, sender keys, access keys, canonical hashing
│   │   ├── envelope/          # SCP envelope creation, parsing, validation
│   │   ├── provenance/        # Data provenance tagging
│   │   ├── economy/           # Economic governance, pricing, spend auth (§19)
│   │   └── sync/              # Offline/sync strategy (§23)
│   │
│   ├── scp-participant/       # One participant's own judgments and private records, pure sync
│   │                          #   (ADR-074): invitation evaluation, Sybil resistance, device attestation,
│   │                          #   attestation renewal, provenance quality, outlet integrity, cost
│   │                          #   estimates, sync alerts, private state and petnames
│   │
│   ├── scp-transport-api/     # What the runtime and a transport agree on (ADR-070): the traits a
│   │                          #   context and the push registrar send through, .well-known/scp
│   │
│   ├── scp-runtime-types/     # Runtime leaf modules no actor or Supervisor code reaches (ADR-070):
│   │   ├── context/           #   config, policy, governance, saga journal, sequence reservations
│   │   ├── crypto/            #   MlsBackend + OpenMLS backend and storage adapter, access keys,
│   │   │                      #   sender keys + key protocol, UCAN minting
│   │   ├── identity/          #   SCPID, blocking, custody migration
│   │   └── ...                #   discovery, economy, provenance, metrics
│   │
│   ├── scp-runtime-core/      # Async orchestration core (ADR-049, ADR-070)
│   │   ├── context/           # Supervisor, ContextActor + dispatch_state, DomainHandlers (the 13
│   │   │                      #   domain traits), ActorDeps, builder providers, shared helpers
│   │   ├── crypto/            # MLS provider and node factory, wrapping
│   │   ├── store/             # ProtocolRepository — typed domain storage (§17.4)
│   │   └── ...                # envelope, identity recovery, push, sync, trust
│   │
│   ├── scp-runtime-<domain>/  # One crate per actor domain (13): broadcast, economy, governance,
│   │                          #   lifecycle, lifecycle-control, messaging, outlets, push, queries,
│   │                          #   saga, standing, trust-recovery, ttl-close. Each holds handler.rs
│   │                          #   (its ContextActor dispatch) and helpers.rs, implements its core
│   │                          #   trait, and depends only on scp-runtime-types and scp-runtime-core
│   │
│   ├── scp-runtime/           # Assembly: domain_handlers() builds DomainHandlers from the 13
│   │                          #   domain crates; holds the tests that build a Supervisor; re-exports nothing
│   │
│   ├── scp-core/              # Facade re-exporting scp-protocol, scp-participant + the runtime crates
│   │
│   ├── scp-identity/          # Native identity subsystem — key-event log, publication, lifecycle;
│   │                          #   NodeNetwork, the one implementor of the sealed IdentityBackend;
│   │                          #   IdentityBackend::resolve returns a ResolutionOutcome (03-identity.md §3.10.10)
│   │
│   ├── scp-dht/               # Retired DHT transport leaf — no resolution path reads it
│   │
│   ├── scp-event-log/         # Merkle event log
│   │
│   ├── scp-alloc/             # Wiping global allocator — wasm-safe leaf, no dependencies; one GlobalAlloc impl and the
│   │                          #   one #[global_allocator] static, which each shipped binary and cdylib links (09-security-model.md §9.15)
│   │
│   ├── scp-clock/             # Clock port — wasm-safe capability leaf (Clock, SystemClock, TestClock)
│   │
│   ├── scp-crypto/            # signature and KEM primitives, ScpSigner, HKDF, pseudonym derivation, UCAN and VAPID JOSE — wasm-safe capability leaf
│   │
│   ├── scp-did/               # Identity data model — wasm-safe (identifier, SigningKeyId, key state, attestation)
│   │   ├── document.rs        # Retired document types; the key state replaces them
│   │   └── attestation.rs     # Key-custody / identity-link attestation types
│   │
│   ├── scp-kel/               # Key-event log codec (SCP-308, slice S1) and verifier (SCP-309, from slice S2) — wasm-safe Layer 0 crate (see "Layered Dependency Graph");
│   │                          #   no async, no I/O; depends on scp-did, and on scp-crypto from S2 (09-security-model.md §9.7.4.2, ADR-063)
│   │
│   ├── scp-mls/               # Synchronous MLS state machine — wasm-safe, shared by node + browser (ADR-057)
│   │
│   ├── scp-client/            # Single-threaded in-browser participant driver over scp-mls (ADR-057)
│   │
│   ├── scp-client-wasm/       # wasm-bindgen browser surface over scp-client (ADR-057)
│   │
│   ├── scp-transport/         # Transport abstraction + adapters
│   │   ├── traits.rs          # TransportAdapter trait (5 methods)
│   │   ├── config.rs          # TransportConfig, CoverTrafficTier, CoverTrafficConfig
│   │   ├── profile.rs         # TransportProfile enum, platform inference (§10.13)
│   │   ├── pool.rs            # ConnectionPool keyed by (relay_url, transport_type)
│   │   ├── manager.rs         # TransportManager — multi-adapter routing, budget enforcement
│   │   ├── cover_traffic.rs   # Cover traffic generation (tier-aware)
│   │   ├── heartbeat.rs       # Heartbeat monitoring, suppression detection
│   │   ├── scoring.rs         # Per-adapter reliability scoring
│   │   ├── nat/               # NAT traversal (STUN, port mapping)
│   │   ├── native/            # SCP native relay adapter (Tier 1, mandatory baseline)
│   │   │   └── server.rs      # Relay server — multi-transport listener
│   │   ├── relay/             # Relay server infrastructure
│   │   ├── quic/              # QUIC adapter (Tier 1, feature = "quic")
│   │   ├── http3/             # HTTP/3 adapter (Tier 1, feature = "http3")
│   │   ├── webtransport/      # WebTransport adapter (Tier 1, feature = "webtransport-wasm")
│   │   ├── udp/               # Constrained device transport (Tier 1, feature = "udp")
│   │   ├── coap/              # CoAP-over-DTLS adapter (Tier 1, feature = "coap")
│   │   ├── nostr/             # Nostr adapter (Tier 2)
│   │   └── webrtc/            # WebRTC adapter (Tier 2)
│   │
│   ├── scp-platform/          # Platform-specific adapters (production impls in bindings/{swift,kotlin}/)
│   │   ├── traits.rs          # KeyCustody, DeviceAttestation, Push, Storage traits
│   │   └── testing/           # In-memory implementations for tests
│   │
│   ├── scp-mcp/               # MCP adapter
│   │   ├── server.rs          # SCP agent as MCP server
│   │   └── client.rs          # SCP agent as MCP client (consuming tools)
│   │
│   ├── scp-testing/           # Network simulation test harness (§16, dev-dependency)
│   │   ├── clock.rs           # SimulatedClock (manual time control)
│   │   ├── relay/             # InMemoryRelay, BehaviorMode, SubscriptionRegistry
│   │   ├── transport.rs       # InMemoryTransport (TransportAdapter over InMemoryRelay)
│   │   ├── simulator/         # NetworkSimulator, SimulatedIdentity, NetworkTopology
│   │   ├── builder.rs         # ScenarioBuilder (fluent API for test setup)
│   │   ├── assertions/        # Distributed invariant checks (Merkle, delivery, ordering, etc.)
│   │   ├── presets.rs         # Canned scenarios (two_party_basic, suppression_scenario, etc.)
│   │   └── conformance/       # Trait conformance macros (transport, storage, key_custody, etc.)
│   │
│   ├── scp-node/              # Application deployment node (§18.6)
│   │   ├── lib.rs             # ApplicationNode, ApplicationNodeBuilder
│   │   ├── http.rs            # axum Router: .well-known/scp + relay WebSocket upgrade
│   │   ├── tls.rs             # ACME TLS provisioning (Let's Encrypt)
│   │   └── well_known.rs      # .well-known/scp generation from node state
│   │
│   ├── scp-relay/             # Standalone SCP native relay server binary
│   │   └── main.rs
│   │
│   ├── scp-media/             # Real-time media transport types (§10.9)
│   │   └── lib.rs             # WebRTC signaling types, MLS key export for DTLS-SRTP
│   │
│   └── scp-ffi/               # Foreign function interface layer
│       ├── src/               # PyO3 definitions → Python (the REFERENCE bridge)
│       ├── uniffi/            # UniFFI definitions → Swift, Kotlin
│       └── napi/              # napi-rs → Node.js/Bun TypeScript (browser = in-tab client over scp-client-wasm, keys on-device, per ADR-057)
│
├── bindings/
│   ├── python/                # python package (scp-python)
│   │   ├── scp_sdk/
│   │   │   ├── __init__.py    # Re-exports
│   │   │   ├── identity.py    # Pythonic wrappers
│   │   │   ├── context.py
│   │   │   ├── trust.py
│   │   │   └── discovery.py
│   │   ├── pyproject.toml
│   │   └── README.md
│   │
│   ├── typescript/            # TypeScript package (@limn-works/scp-ts)
│   │   ├── src/
│   │   │   ├── index.ts
│   │   │   ├── identity.ts
│   │   │   └── context.ts
│   │   ├── package.json
│   │   └── tsconfig.json
│   │
│   ├── swift/                 # Swift package (generated by UniFFI)
│   │   └── Sources/SCP/
│   │
│   └── kotlin/                # Kotlin multi-module SDK (UniFFI + platform adapters)
│       ├── scp-kt/    # Core JVM module
│       └── scp-kt-android/  # Android platform adapter module
│
└── .docs/                     # Project knowledge (specs, ADRs, planning, standards)
    ├── specs/                 # Protocol specification (modular, one file per topic)
    ├── adrs/                  # Architecture Decision Records
    ├── architecture.md        # This document
    └── sketch.md              # API surface sketches
```

### 2.2 Protocol Engine Components

Each component has a defined responsibility boundary and communicates with others through typed Rust interfaces.

**ProtocolRepository** — typed domain storage layer (§17.4):

```
Responsibilities:
  • Maps all structured protocol operations to flat KV Storage calls
  • Key convention enforcement (§17.3): {namespace}/{entity_id}/{sub_key}
  • Serialization: MessagePack with version envelopes (StoredValue<T>)
  • Lazy on-read migration (§17.10)
  • Context cleanup via delete_prefix
  • UCAN nonce replay prevention via exists check
  • OpenMLS StorageProvider bridge (§17.9)

Depends on:
  • Platform Adapter (Storage trait — 6 async methods)

State:
  • All protocol state flows through ProtocolRepository to Storage:
    context state, membership, sender keys, event logs, nonces,
    key-state cache, TOFU records, outlets, sessions, relay scores, identity
```

**Context Manager** — the central coordinator:

```
Responsibilities:
  • Context create / join / leave / close state machine
  • ContextMode dispatch: Encrypted (MLS) vs. Broadcast (per-author keys, §5.14)
  • Membership tracking (who's in, what role)
  • Role and capability ceiling enforcement
  • Outlet registration and invocation routing
  • Governance proposal processing
  • TTL timer management and expiry handling
  • Memory scope enforcement (key destruction triggers)

Depends on:
  • Crypto Layer (MLS group management, UCAN validation)
  • Identity Manager (key-state resolution, agent instantiation)
  • Transport Adapter (envelope delivery)
  • Event Log (append events, generate proofs)
  • ProtocolRepository (context state persistence — §17.4)

State:
  • Active contexts (in-memory + persisted via ProtocolRepository)
  • TTL timers
  • Role/capability maps per context
```

**Identity Manager:**

```
Responsibilities:
  • Identity inception — compose and publish the inception event, whose digest is the identifier (`09-security-model.md` §9.7.4.2 R2, R13)
  • Resolution with security verification (§9.6)
    - Replay the key-event log, recompute the identifier, derive the key state (`09-security-model.md` §9.7.4.2 R2, R8)
    - Apply R11's first-contact floor over listed node URLs read to exhaustion, and report every valid branch it does not adopt (`09-security-model.md` §9.7.4.2 R11, §9.7.4.3)
  • Key rotation (triggers MLS Update in all active contexts — §9.7.4)
  • Key Continuity Verification — safety numbers (§9.11)
  • Compromise recovery flow orchestration (§9.12)
  • KeyPackage management — publish/rotate pre-key bundles on relays (§9.7.4)
  • Attestation creation/verification/revocation
  • Identity private state (block lists, mute lists, preferences)
  • Agent instantiation per context

Depends on:
  • Platform Adapter (key custody — Secure Enclave / Keystore)
  • Crypto Layer (signing, key derivation, MLS KeyPackage generation)
  • Transport Adapter (key-event record and service-record publication, KeyPackage distribution)

State:
  • Local key-event log and service record
  • Key handles (never raw keys — always via platform adapter)
  • TOFU key records — first-seen keys for contacts (§9.6.4)
  • Verification records — which contacts have been verified out-of-band (§9.11)
  • KeyPackage buffer (recommended 10 per relay — §9.7.4)
  • Attestation cache
  • Private state log (encrypted, synced across devices)
```

**Trust Engine:**

```
Responsibilities:
  • Four-layer trust evaluation
  • Behavioral record computation from event logs
  • Attestation validation (signature + evidence + freshness)
  • Discovery provenance evaluation
  • Endorsement tracking and accuracy computation
  • Challenge-response protocol

Depends on:
  • Event Log (behavioral data source)
  • Identity Manager (attestation verification)
  • Context Manager (context membership data)

State:
  • Behavioral record cache (computed, not stored)
  • Trust evaluation cache (TTL-based)
```

**Discovery Engine:**

```
Responsibilities:
  • Capability resolution — read an identity's self-asserted capability URIs from its service record (`03-identity.md` §3.10.13)
  • Context management — join/leave contexts with discovery tools, bootstrap defaults
  • Unified search — merge results from local contacts and contexts with discovery tools
  • Agent registration/deregistration in contexts with discovery tools
  • Local contact index — cache of resolved key states and service records for instant lookup

Depends on:
  • Context Manager (contexts with discovery tools are standard contexts — join, outlet invocation)
  • Identity Manager (resolution for capability lookup, service-record writes)
  • Transport Adapter (service-record publication)

State:
  • Local contact index (cached key states and service records, bounded refresh)
  • Known bootstrap context IDs (defaults + user-added)
  • Registration state per context
```

**Crypto Layer** (wraps external libraries — see .docs/specs/09-security-model.md §9.5 for primitive specification, §9.7 for MLS integration):

```
┌─────────────────────────────────────────────────────────────────┐
│  Crypto Layer                                                    │
│  Suite: SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384      │
│  Single ciphersuite for v1 — no negotiation (§9.5)              │
│                                                                  │
│  ┌──────────────────────┐  ┌──────────────────────┐            │
│  │ MLS Module            │  │ UCAN Module          │            │
│  │ (OpenMLS)             │  │ (native impl)        │            │
│  │                       │  │                      │            │
│  │ • create_group        │  │ • create_token       │            │
│  │ • add_member          │  │   (mandatory nonce)  │            │
│  │   (Welcome + HPKE)    │  │ • validate_chain     │            │
│  │ • remove_member       │  │ • check_revocation   │            │
│  │   (Commit + epoch     │  │ • delegate           │            │
│  │    advance)           │  │                      │            │
│  │ • encrypt             │  └──────────────────────┘            │
│  │   (+ membership_tag)  │                                      │
│  │ • decrypt             │  ┌──────────────────────┐            │
│  │   (verify gen number) │  │ Security Module      │            │
│  │ • ratchet (epoch      │  │ (NEW — §9)           │            │
│  │   advance, old keys   │  │                      │            │
│  │   MUST be deleted)    │  │ • dedup_check        │            │
│  │ • update (PCS —       │  │   (hash + seq +      │            │
│  │   recommended 24h)    │  │    timestamp)        │            │
│  │ • publish_keypackages │  │ • verify_continuity  │            │
│  │ • destroy_keys        │  │   (safety numbers)   │            │
│  │   (+ platform attest) │  │ • generate_checkpoint│            │
│  └──────────────────────┘  │   (relay consistency) │            │
│                             │ • verify_checkpoint   │            │
│  ┌──────────────────────┐  │ • initiate_recovery   │            │
│  │ Merkle Module         │  │ • destroy_attest     │            │
│  │                       │  │   (ephemeral keys)   │            │
│  │ • append              │  └──────────────────────┘            │
│  │ • prove               │                                      │
│  │ • verify              │  ┌──────────────────────┐            │
│  │ • checkpoint          │  │ Envelope Module      │            │
│  │   (for relay          │  │                      │            │
│  │    consistency §9.9)  │  │ • create             │            │
│  └──────────────────────┘  │ • parse              │            │
│                             │ • sign (composite —│            │
│                             │   binds all fields)  │            │
│                             │ • verify_signature   │            │
│                             └──────────────────────┘            │
│                                                                  │
│  MLS ↔ SCP concept mapping (§9.7.1):                            │
│    MLS Group       = SCP Context                                 │
│    MLS Member      = SCP Agent (identifier + context role)       │
│    MLS Epoch       = SCP Context epoch                           │
│    MLS DS          = SCP relay(s) — explicitly untrusted         │
│    MLS AS          = key-state resolution + UCAN validation      │
│    MLS KeyPackage  = Pre-key bundle for offline member addition  │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

**MLS Module responsibilities (§9.7):**
- One MLS group per SCP context in Encrypted mode (1:1 mapping)
- Forward secrecy: SDK MUST delete old epoch keys after Commit (§9.7.2)
- Post-compromise security: SDK MUST issue periodic MLS Updates, recommended every 24 hours (§9.7.3)
- Key lifecycle: generation (HSM-backed), distribution (KeyPackages on relays), rotation (a key event → MLS Update in all contexts), destruction (platform-attested, §9.15)
- Broadcast mode (§5.14) does NOT use MLS for content — it substitutes per-author AES-256-GCM broadcast keys with a pull-based key distribution protocol (identical to sender keys §9.16.2). Broadcast content has no MLS forward secrecy (mitigated by epoch rotation on block events) and a public routing_id = SHA-256(context_id). The owner and the authors form an MLS group that orders the authors' governance; subscribers are not members (§5.14.13, ADR-066 decision 38).

**Security Module responsibilities (§9.8–§9.12):**
- Three-layer replay prevention: MLS generation numbers + hash dedup (10K cache) + timestamp bounds (5-min tolerance)
- Key Continuity Verification: Signal-style safety numbers for identifier verification (§9.11)
- Relay Consistency Protocol: periodic Merkle root comparison for equivocation detection (§9.9.3)
- Compromise recovery: ordered key rotation across all contexts (§9.12)
- Ephemeral key destruction with platform attestation (§9.15)

### 2.3 Dependency Graph

```
              ┌── scp-ffi ────────────┐
              │   (PyO3, UniFFI,      │
              │    napi-rs)            │
              └──────┬────────────────┘
                     │
                     ▼
               scp-core (facade) ◄──── scp-mcp
                     │
              ┌──────┴──────┐
              ▼              ▼
         scp-runtime    scp-protocol
         (assembly)          │
              │              │
              ├──► scp-runtime-<domain> ×13 ──► scp-runtime-core, scp-runtime-types
              ├──► scp-runtime-core ──► scp-runtime-types
              ├──► scp-protocol
              ├──► scp-platform
              ├──► scp-identity
              │    scp-protocol ──► scp-did
              │                 ──► scp-crypto
              │                 ──► scp-clock
              │                 ──► scp-event-log
              ▼
  scp-transport    scp-identity
            │            │
            ▼            ▼
         scp-platform (traits)
              │
              ▼
     scp-clock  scp-crypto  scp-did (wasm-safe capability leaves)

   scp-event-log (Merkle event log)
        │
        └──► scp-clock, scp-crypto, scp-did

   scp-node (§18.6 — application deployment)
        │
        ├──► scp-core
        ├──► scp-transport
        └──► scp-platform

   scp-relay (standalone binary)
        │
        └──► scp-transport

   scp-media (real-time media types, §10.9)
        │
        └──► scp-core

   scp-testing (dev-dependency, §16)
        │
        ├──► scp-core
        ├──► scp-transport
        └──► scp-platform
```

Build order follows the dependency graph bottom-up: platform traits → transport → core → FFI → bindings.

`scp-testing` is a dev-dependency only — it depends on core, transport, and platform but is never imported by production code. It provides the network simulation harness (InMemoryRelay, InMemoryTransport, SimulatedClock, ScenarioBuilder), trait conformance test macros, and distributed assertion utilities. See `.docs/specs/16-test-infrastructure.md` for the full specification.

### 2.4 Context Nesting

Contexts can form parent-child relationships (spec §5.13, ADR-008). A child context is a full context — its own MLS group, event log, governance, roles, outlets, ceiling, and membership — structurally and cryptographically linked to one or more parents.

**Single-parent nesting** creates sub-spaces within a context: per-task rooms, per-topic channels, breakout sessions. The child narrows the parent's scope. **Multi-parent nesting** creates a governed bridge between contexts — a shared collaboration space where members from different parent contexts interact as peers. This is the symmetric complement to outlet interfaces (§6.2): outlet interfaces are asymmetric and per-call; multi-parent children are symmetric and persistent.

**Ceiling inheritance.** A child's capability ceiling must be less than or equal to the intersection of all parent ceilings. This is enforced at creation time and prevents capability escalation through nesting. If a parent ceiling shrinks post-creation, the child ceiling is retrospectively reduced to maintain the invariant.

**Membership eligibility.** A member must belong to at least one parent to be eligible for the child. Eligibility is continuous — removal from a member's only parent triggers eviction from the child (MLS `remove_member`, sender key rotation, event log entry). Joining a child never grants membership in any parent, and child membership never confers eligibility for siblings.

**Lifecycle coupling.** No orphans: when the last parent closes, the child closes regardless of configuration. TTL inheritance bounds a child's TTL by the minimum parent TTL. Each parent's `on_sever` behavior is configurable independently — `cascade_close` (child closes), `evict_unique_members` (remove members eligible only through the severed parent), or `preserve_membership` (child continues, members keep their seats).

**Parent governance configuration.** Per-parent authority is configured at creation time and immutable thereafter. Configurable permissions include `canCloseChild`, `canEvictMembers`, `canRestrictCeiling`, and `requiresApprovalFor` (governance changes, outlet registration, ceiling changes, membership changes). Both parents see and consent to each other's configuration before the child is created.

**Cryptographic binding.** Parent context IDs and the content hash of the parent governance configuration are included in the MLS `group_context` extensions field. The child's `group_id` is derived from this `group_context`, making the parent lineage part of the cryptographic group identity. Lineage is unforgeable — claiming different parents would require a different MLS group. Two independent verification paths (MLS `group_context` and Merkle-tree event log) must both be compromised to forge lineage.

**Depth limit.** Nesting depth is unbounded by default — contexts that need deep hierarchies (organizational structures, layered communities) simply nest. Contexts wanting to bound complexity set an explicit limit via `ContextParams::max_nesting_depth` (e.g., `Some(3)` for the previous behavior). See ADR-043. Ceiling intersection naturally constrains what deep nesting can achieve, and lifecycle cascade depth is bounded by the hierarchy itself.

### 2.5 Abstraction Boundaries and Replaceable Subsystems

SCP's architecture is built on trait-based dependency injection. Every external capability — key custody, storage, transport, key-state resolution, event log persistence, crypto operations, payments — is abstracted behind a Rust trait. Production and testing implementations share identical API surfaces. Any implementation can be replaced without touching calling code.

This section documents the layered dependency graph, every replaceable subsystem, the trait contracts they must uphold, and the architectural invariants that must never be violated.

#### 2.5.1 Layered Dependency Graph

Dependencies flow strictly upward. No crate may depend on a crate at a *higher* layer; intra-layer edges are permitted but must be acyclic. The Layer 0 capability leaves (`scp-clock`, `scp-crypto`, `scp-did`, `scp-sqlite-pools`) are mutually independent — each depends only on external crates (`scp-did` on `p256` directly), so there are no intra-layer edges among them. Two Layer 0 crates are not leaves, and their edges are Layer 0's only intra-layer edges. `scp-kel` depends on `scp-did` and `scp-crypto`. `scp-platform` depends on `scp-crypto`, because the `Pseudonym` type its `KeyCustody` trait returns validates its P-256 point and computes its routing id there; on `scp-kel`, because `KeyEventSigner` is a supertrait of `KeyCustody` (ADR-006, amended 2026-10-20); and, under its `sqlite` feature, on `scp-sqlite-pools`. No Layer 0 crate depends on `scp-platform`, and `scp-kel` depends only on leaves, so the edges are acyclic. `scripts/check-protocol-deps.sh` refuses any other SCP dependency of `scp-platform` and any `scp-platform` dependency of `scp-kel`. Violations are compile errors (separate crates) or PR review failures (internal modules).

```
Layer 0 ─ scp-alloc                 Wiping global allocator (09-security-model.md §9.15). Wasm-safe leaf;
           │                          no dependencies. Only the shipped binaries and cdylibs, and the
           │                          relay template and scaffold outside the workspace, depend on it.
           │  scp-clock               Clock port (wall-clock time). Wasm-safe leaf.
           │  scp-crypto             signature and KEM primitives (09-security-model.md §9.5),
           │                          the ScpSigner trait, HKDF, pseudonym derivation and
           │                          routing id, JOSE, and CustodyFailure. Wasm-safe leaf.
           │  scp-did                Identity data model (identifier, SigningKeyId, key state,
           │                          attestation). Wasm-safe leaf; deps =
           │                          the `p256` crate directly (no SCP deps).
           │  scp-sqlite-pools        Opens SQLCipher connections with SQLite's reusable pools
           │                          off (§17.6, §9.15). Leaf; no SCP dependencies.
           │  scp-kel                 Key-event log codec and verifier (09-security-model.md
           │                          §9.7.4.2; ADR-063). Wasm-safe and synchronous; its SCP
           │                          dependencies are scp-did and scp-crypto.
           │  scp-platform            Platform abstraction traits (KeyCustody, Storage,
           │                          DeviceAttestation, Push). Depends on scp-crypto, scp-kel,
           │                          and (feature `sqlite`) scp-sqlite-pools; the other
           │                          Layer 0 crates depend on no SCP crate but the ones named.
           │
Layer 1 ─ scp-protocol              Pure sync protocol types (no tokio, wasm32-compatible).
           │  scp-participant         One participant's own judgments and private records: code whose
           │                          answer members need not agree on (ADR-074). Pure and synchronous.
           │                          Depends on scp-protocol and Layer 0.
           │  scp-transport-api       What the runtime and a transport agree on: the traits a context and
           │                          the push registrar send through, and the `.well-known/scp` document
           │                          (ADR-070). Depends on scp-identity, scp-protocol and scp-did.
           │  scp-runtime-types       Runtime leaf modules: config, policy, MLS backend, keys, UCAN (ADR-070).
           │  scp-runtime-core        Async orchestration core: Supervisor, ContextActor, the 13 domain
           │                          traits in DomainHandlers (ADR-049, ADR-070). Depends on scp-runtime-types.
           │  scp-runtime-<domain>    13 domain crates; each implements one core trait and depends only on
           │                          scp-runtime-types and scp-runtime-core, never on a sibling.
           │  scp-runtime             Assembly: builds DomainHandlers from the 13 domain crates.
           │  scp-core                Facade re-exporting scp-protocol, scp-participant and the runtime crates.
           │  scp-identity            Native identity subsystem — key-event log composition,
           │                          resolution and publication over the SCP node network
           │                          (NodeNetwork); imports the identity model from scp-did.
           │  scp-dht                  Retired DHT transport leaf; no resolution path reads it.
           │  scp-event-log           Merkle event log.
           │  scp-mls                 Synchronous MLS state machine (wasm-safe; ADR-057).
           │  scp-client              In-browser participant driver over scp-mls (ADR-057).
           │  scp-client-wasm         wasm-bindgen browser surface over scp-client (ADR-057).
           │                          Depend on scp-clock / scp-crypto / scp-did and scp-platform.
           │
Layer 2 ─ scp-transport             Transport abstraction + native relay adapter.
           │  scp-mcp                 MCP bridge (server + client).
           │  scp-media               Media session handling.
           │                          All depend on scp-core (and transitively layers 0).
           │
Layer 3 ─ scp-node                  Application deployment node (AGPL boundary).
           │  scp-ffi                 Language bindings (PyO3, UniFFI, napi-rs).
           │  scp-relay               Standalone relay binary.
           │                          Depend on layers 0-2 as needed.
           │
Layer 4 ─ scp-testing               Dev-dependency only. Network simulation harness,
                                      trait conformance macros, distributed assertions.
                                      Depends on scp-core, scp-transport, scp-platform.
                                      Never imported by production code.
```

**Completed extractions:** `scp-identity` and `scp-event-log` have been extracted from `scp-core` into standalone Layer 1 crates. `scp-protocol` (pure sync types) and `scp-runtime` (async orchestration) have been extracted from the original `scp-core`, which is now a thin facade re-exporting both. The former `scp-primitives` junk-drawer was dissolved into three single-responsibility wasm-safe capability leaves — `scp-clock` (the `Clock` port), `scp-crypto` (signature verification), and `scp-did` (the identity data model, which also absorbed the document and attestation types that had been parked in `scp-protocol`) — per ADR-057's Amendment (no generality-tier crate: universality is not a domain). `scp-identity` keeps its native resolution and lifecycle subsystem as one crate, because the identity-**backend** layer is bidirectionally fused with the async, `scp-platform`-coupled identity types (ADR-057 rejected alternative 5), and it imports the identity model from `scp-did`. The DHT **transport** layer was separable and sits in the native `scp-dht` leaf behind a one-way edge (ADR-057 T1c-a), and ADR-063 retired the resolution path that read it. The synchronous MLS state machine was lifted into the wasm-safe `scp-mls`, shared by the native runtime and the in-browser client (`scp-client` / `scp-client-wasm`), per ADR-057.

#### 2.5.2 Replaceable Subsystems

Every subsystem in the table below is injected through a trait. Callers never construct concrete implementations directly.

| Subsystem | Trait | Location | Replaceability | What breaks if replaced |
|---|---|---|---|---|
| Key custody | `KeyCustody` | `scp-platform/src/traits.rs` | Full | Nothing — designed for hardware (Secure Enclave, Android Keystore), software, and in-memory swap. |
| Storage | `Storage` | `scp-platform/src/traits.rs` | Full | Nothing — Keychain, encrypted SQLite, IndexedDB, in-memory all supported. |
| Device attestation | `DeviceAttestation` | `scp-platform/src/traits.rs` | Full | Nothing — App Attest, Play Integrity, synthetic for testing. |
| Push notifications | `Push` | `scp-platform/src/traits.rs` | Full | Nothing — APNs, FCM, synthetic. |
| Transport | `TransportAdapter` | `scp-transport/src/traits.rs` | Full | Nothing — native relay, Nostr, Matrix, Hyperswarm, libp2p, WebSocket, WebRTC, custom. |
| Identity backend | `IdentityBackend` | `scp-identity/src/lib.rs` | None — sealed | Not replaceable by a caller: `NodeNetwork` is its one implementor, and the bridge instance's identity registry builds it (`03-identity.md` §3.10.10). The seam ADR-063 names stays inside `scp-identity`. |
| MLS primitives | `MlsBackend` | `scp-runtime-types/src/crypto/mls/` | Partial | MLS is protocol-fundamental; the OpenMLS implementation is swappable but any replacement must implement RFC 9420 with the SCP ciphersuite. |
| OpenMLS storage | `OpenMlsStorageAdapter` | `scp-runtime-types/src/crypto/mls/storage_adapter.rs` | None — internal to the OpenMLS `MlsBackend` | Not intended for replacement; swapping this only makes sense if the OpenMLS-based `MlsBackend` itself is replaced. |
| Context transport | `ContextTransportProvider` | `scp-transport-api/src/context.rs` | Full | Nothing — wraps transport for context-scoped operations. |
| Context event log | `ContextEventLogProvider` | `scp-runtime-core/src/context/builder.rs` | Full | Nothing — in-memory, SQLite, custom backend. |
| Saga journal | `SagaJournal` | `scp-runtime-types/src/context/supervisor/saga_journal.rs` | Full | Nothing — durable append-only coordinator log for cross-context sagas. |
| Cold-tier storage | `ColdTierProvider` | `scp-core/src/event_log/tiered_storage.rs` | Full | Nothing — relay-hosted cold storage, local archive, custom. |
| Payment rail | `PaymentAdapter` | `scp-core/src/economy/adapter.rs` | Full | Nothing — x402, Lightning, SPL, Stripe, test ledger. |

#### 2.5.3 Trait Contracts

Each replaceable trait imposes invariants that every implementation must uphold. Full Rustdoc lives in the source; this section provides the map.

**`KeyCustody`** (scp-platform) — `Send + Sync`, async methods.
- Private key material never leaves the custody boundary. Callers receive opaque `KeyHandle` values.
- `generate_keypair` returns a new handle; implementations may back this with hardware (Secure Enclave, Keystore) or software.
- `sign` and `decapsulate` enforce `KeyType` correctness (composite signing keys for signing, MLKEM1024-P384 keys for decapsulation). Wrong type returns `PlatformError::WrongKeyType`.
- `derive_pseudonym` keys the HMAC with a private-derived `pseudonym_secret` (never the public key — that would be a membership-enumeration oracle): `HMAC-SHA256(pseudonym_secret, context_id || "scp-pseudonym")` fed through the seed-to-scalar step of spec §9.10.4 into a P-256 keygen. Software custody derives `pseudonym_secret` via HKDF-SHA256 over the `#active` key's 32-byte seed and is cross-platform deterministic; hardware custody uses a device-local secret and is device-local by design. See spec §9.10.4.A (and ADR-006).
- `destroy_key` irrevocably removes material. Subsequent operations on the handle return `PlatformError::KeyNotFound`.

**`Storage`** (scp-platform) — `Send + Sync`, async methods.
- Six methods: `store`, `retrieve`, `delete`, `list_keys`, `delete_prefix`, `exists`.
- Keys are UTF-8 strings; values are opaque `&[u8]`.
- `list_keys` returns keys in lexicographic order.
- `delete_prefix` returns the count of deleted keys.
- `exists` checks presence without reading (used for UCAN nonce replay prevention).
- Implementations must be durable across process restarts (exception: in-memory testing adapter).

**`DeviceAttestation`** (scp-platform) — `Send + Sync`, async methods.
- `attest` produces a platform-specific token. `verify` validates it.
- The testing adapter always returns synthetic tokens that verify successfully.
- Production implementations wrap App Attest (iOS) or Play Integrity (Android).

**`Push`** (scp-platform) — `Send + Sync`, async methods.
- `register` obtains a platform push token. `handle_notification` returns one fixed `WakeSignal` for every payload it accepts (§10.7 opacity, ADR-006).

**`TransportAdapter`** (scp-transport) — `Send + Sync`, dyn-compatible (boxed futures).
- Five methods: `send`, `subscribe`, `unsubscribe`, `query`, `delete`.
- `send` returns a `BlobId` (SHA-256 of the envelope wire bytes).
- `subscribe` returns a `Pin<Box<dyn Stream<Item = TransportEvent> + Send>>`. The stream emits `Envelope`, `Error`, `BackfillComplete`, `Reconnected`, `Terminated`, and `SuppressionDetected` events. Adapters handle reconnection internally.
- `delete` is best-effort — untrusted transports may ignore it.
- Adapters map transport-specific semantics (WebSocket, Nostr relay, libp2p, etc.) onto this uniform interface.

**`IdentityBackend`** (scp-identity) — `Send + Sync`, async, sealed. `03-identity.md` §3.10.10 declares the trait's methods with their return types and their error type, and this entry lists none of its own. ADR-063 names the seam.

**Identity ownership and crate edges.** Each SCP instance owns its identities. `CoreFields::new` takes the instance's encrypted storage and node client and builds, in the bridge instance, the instance's `IdentityRegistry`, its one `Arc<NodeNetwork>` and its one `RecordLock` (`03-identity.md` §3.10.10). Every identity operation is a registry method, which the registry serves or which the identity's actor in the bridge instance serves, on `scp-identity` alone, with no Supervisor (ADR-049, the actor-per-context concurrency model, Decision 17 as amended 2026-12-20). The crate edges:
- `NodeNetwork` and the sealed `IdentityBackend` live in `scp-identity`, which depends on `scp-kel`, `scp-platform` and the node client crate.
- `scp-runtime` depends on `scp-identity`, an edge that already exists.
- `NodeId`, the URL-derived node identifier, lives in `scp-did`, which depends on no SCP crate.
- `scp-protocol` gains only pure types: `NodeAddress`, the node record structs and their preimage builders. It gains no async dependency, so `scripts/check-protocol-deps.sh` holds.
- The node's public-record store is built in `scp-node`, which already depends on `scp-identity`, so the store adds no crate edge.

**`MlsBackend`** (scp-runtime-types/crypto/mls) — `Send + Sync`, async methods (via `#[async_trait]`). Replaces the deleted `ContextCryptoProvider` (ADR-049).
- Stateless MLS primitives: `create_group`, `add_member_raw`, `remove_member_raw`, `encrypt`, `decrypt`, `advance_epoch`, `validate_key_package`, `generate_key_package`, `join_from_welcome`. `decrypt` merges a received Commit.
- Methods take `&mut ScpMlsGroup` (or equivalent) as an explicit parameter; the trait owns no state.
- **RFC 9420 conformance required.** The SCP ciphersuite (§9.5) is fixed; methods that accept ciphersuite arguments MUST reject any other.
- **Side-effect class.** `validate_key_package` is side-effect-free (inspects the input, returns a verdict; does not persist or mutate). All other methods mutate the group they operate on.
- **Cancellation.** Methods that mutate group state (`create_group`, `add_member_raw`, `remove_member_raw`, `encrypt`, `decrypt`, `advance_epoch`, `join_from_welcome`) are cancel-hostile in the general case: a cancelled call leaves the `&mut ScpMlsGroup` in an implementation-defined state. Callers (the per-context actor) therefore do NOT cancel these mid-flight; an actor processes each command to completion. `validate_key_package` and `generate_key_package` are cancel-safe.
- **Rollback idempotency.** Any rollback helper (e.g., reverting a provisional member-add when a downstream step fails) MUST be idempotent: calling it twice is equivalent to calling it once. Handlers rely on this when unwinding on error.
- Orchestration (seal/open envelopes, rotate_sender_key, execute_revoke, etc.) lives in handler functions on `&mut PerContextState`, NOT in the trait.

**HPKE primitives (direct call, no trait)** — `scp_protocol::crypto::hpke::p256`. HPKE is not injected through a trait: an `HpkeBackend` trait had one implementation and no method callers and was deleted (ADR-049 §6). The direct call carries these requirements:
- **RFC 9180 conformance required**, with the SCP HPKE suite (§9.5): KEM MLKEM1024-P384 (0x0051), KDF `HKDF-SHA384` (0x0002), AEAD `AES-256-GCM` (0x0002).
- **AAD discipline.** Callers pass `info` bytes that act as the HPKE context-binding / AAD. The call MUST pass `info` through to RFC 9180 unchanged — no implicit prefixing, no truncation.
- **Randomness.** Sealing is randomized per RFC 9180 (nonce managed internally). Wrapping-keypair generation MUST use a cryptographically secure random source (OsRng or equivalent); deterministic key generation is not permitted.
- Used by sender-key distribution, access-key distribution, and invitation sealing.

**`OpenMlsStorageAdapter`** (scp-runtime-types/crypto/mls/storage_adapter) — `Send + Sync`, async methods. **Internal to the OpenMLS-based `MlsBackend`; not intended as an independent replacement point.**
- Bridges OpenMLS's sync `StorageProvider` trait to SCP's async `Storage`.
- Each read/write wraps `spawn_blocking` so the upstream sync trait does not pin async worker threads.
- Per-actor `OpenMlsBackend` instances share the underlying adapter; OpenMLS namespaces keys by MLS `group_id`, preventing cross-actor collision.

**`ContextTransportProvider`** (scp-transport-api/context) — `Send + Sync`, async methods (except `is_connected`).
- `is_connected` returns a boolean — no side effects, no cancellation concerns.
- `publish_context` and `delete_published` are scoped by context ID.
- `send_message` delivers encrypted payloads through the transport layer.
- **Cancellation.** `publish_context`, `delete_published`, and `send_message` are cancellation-aborts-cleanly: a cancelled call releases internal state, but the handler treats cancellation as a send failure and does not assume the remote observed or did not observe the call. Retry is the caller's responsibility.

**`ContextEventLogProvider`** (scp-runtime-core/context) — `Send + Sync`, async methods.
- `init_event_log` creates an empty Merkle event log for a context.
- `append_event` appends a named event. **Cancel-safe:** persists first, commits to in-memory chain only after durable write succeeds. Returns `Err` on persist failure; in-memory chain never advances speculatively. A cancelled `append_event` either completes durably (in-memory advances) or leaves both persisted and in-memory unchanged — never one without the other.
- `destroy_event_log` is for rollback — idempotent.

**`SagaJournal`** (scp-runtime-types/context/supervisor) — `Send + Sync`, async methods. Full contract in §17.16.1 and §9.4.3 (commitment + bearer discipline).
- Construction — fail-closed if the backing storage cannot durably flush or cannot provide at-rest encryption for secret-bearing saga types (§9.4.3).
- `append` — durable append per saga identifier; persisted format MUST make partial writes detectable on reload (e.g., length prefix plus checksum). Cancel-hostile; `load_unresolved` is the sole post-cancel recovery signal.
- `load_unresolved` — latest entry per unresolved saga; skips or reconciles any torn-write entries detected on scan. Cancel-safe.
- `mark_resolved` — terminal marker; synchronously overwrites on-disk evidence for secret-bearing sagas. Cancel-hostile for secret-bearing sagas (overwrite MUST complete on the next process start before the journal reopens).

**`ColdTierProvider`** (scp-core/event_log) — `Send + Sync`, async methods.
- Fetches Merkle inclusion proofs for cold-tier events from relay storage.
- The provider does NOT verify proofs — the caller verifies against the expected Merkle root. Relays are untrusted.

**Not a replaceable trait: send-sequence reservation (spec §5.15.7).** The send-sequence reservation protocol (monotonic numbering with release-on-failure) is an actor-internal invariant, not a replaceable trait surface. The reference implementation uses an RAII guard inside `ContextActor`; non-Rust reference implementations use an equivalent mechanism robust against panic, cancellation, and exception propagation. Third parties do not implement a `SendSequenceAllocator` trait because the guarantees it must provide (sequence consumed iff ciphertext handed to transport; release on any earlier terminal outcome) are co-invariants with the actor's state-ownership model and cannot be correctly enforced from outside the actor. Callers observe only the spec-level guarantee.

**`PaymentAdapter`** (scp-core/economy) — `Send + Sync`, async methods (RPITIT).
- Authorize/capture two-phase pattern: `authorize` reserves funds, `capture` settles, `void` cancels.
- `verify_authorization` confirms an authorization is authentic and unexpired (prevents forgery).
- `verify` checks adapter-specific proof (on-chain state, preimage hash, etc.).
- `refund` supports full and partial refunds.
- `capabilities` returns supported currencies, streaming support, batch auth, single-step, and min/max amounts.

#### 2.5.4 Architectural Invariants

These rules must not be violated. They are enforced by the crate dependency graph (compile errors for cross-crate violations) and by PR review (for intra-crate violations).

1. **scp-core must never import from scp-transport.** This is the transport independence invariant. The protocol engine has no knowledge of any specific transport mechanism. Transport is injected via `ContextTransportProvider` at the context builder level.

2. **scp-platform has zero protocol knowledge.** It defines four platform abstraction traits and their supporting types. It must never import from scp-core, scp-transport, or any other protocol crate.

3. **Identity module must never import from context module.** Identity is foundational — it composes inception events, manages keys, and derives a key state from a key-event log. It must not depend on context lifecycle, membership, or governance. The reverse dependency (context depends on identity) is correct.

4. **Event log module must never import from context, crypto, or identity.** The event log is a standalone Merkle tree data structure. It stores hashes of events — it does not interpret them. Any protocol-level meaning is the caller's responsibility.

5. **All external dependencies are injected via traits, never constructed directly.** No module creates a concrete `InMemoryStorage` or `NativeRelayAdapter` — it receives an implementation through a generic parameter or trait object.

6. **FFI crates expose the public API surface — no internal module structure leaks through.** Python, TypeScript, Swift, and Kotlin users see a flat, idiomatic API. Internal crate boundaries, module paths, and Rust-specific patterns are hidden by the FFI layer.

7. **scp-testing is a dev-dependency only.** It must never be imported by production code. It provides InMemoryRelay, InMemoryTransport, SimulatedClock, ScenarioBuilder, trait conformance macros, and distributed assertion utilities.

8. **Dependency direction is strictly downward through layers.** A crate at Layer N may depend on crates at Layer N-1 or below, never at Layer N or above. scp-transport (Layer 2) may depend on Layer 1 crates and on scp-platform (Layer 0), but scp-core must never depend on scp-transport. scp-transport takes scp-protocol and scp-runtime-types, not scp-core or scp-runtime-core, so it compiles beside the runtime and not after it (ADR-070, amendment of 2026-12-28).

### 2.6 Transport Layer Architecture

The transport layer (`scp-transport`) abstracts all relay communication behind the `TransportAdapter` trait. It provides four Tier 1 adapters (WebSocket, QUIC, WebTransport, UDP/DTLS), a profile-aware resource management system, and connection pooling. For the full navigation guide, see [docs/guides/architecture.md](../docs/guides/architecture.md).

#### Transport Profiles (§10.13, ADR-036)

Transport profiles bundle connection strategy, cover traffic tier (§9.10.6), relay count, reconnect behavior, and connection budget for a device class. The `TransportProfile` enum (`profile.rs`) has four variants — `Server`, `Desktop`, `Mobile`, `Constrained` — each carrying default values for `min_relays`, `max_connections`, `reconnect_backoff_range`, and `cover_traffic_tier`. The SDK infers a profile from the platform via `#[cfg(target_os)]` with runtime refinement for Linux (headless → Server, low-memory → Constrained, fallback → Desktop).

All profile-aware components read defaults from the active profile:
- `CoverTrafficTier::from_profile()` maps Server/Desktop → Full (30s/1024B), Mobile → Reduced (120s/256B), Constrained → Off.
- `ConnectionPool` enforces max connections per profile (Server=unlimited, Desktop=50, Mobile=10, Constrained=2).
- `TransportManager` uses profile-driven reconnect backoff and mobile connection shedding.

#### Connection Pool and Budget (§10.13.2–§10.13.3, ADR-036)

`ConnectionPool` (`pool.rs`) is keyed by `(relay_url, transport_type)`. At most one connection per relay per transport type. Cross-`TransportManager` sharing via `Arc<ConnectionPool>`.

Budget enforcement: when `max_connections` is reached, the least-recently-used connection is closed and its subscriptions are migrated to a surviving connection to the same relay, or trigger relay reassignment. The `Mobile` profile proactively sheds connections idle for 5+ minutes and relies on push notification bridging (§10.7).

#### Tier 1 Transport Bindings (§10.14–§10.16, ADR-037)

All Tier 1 adapters use the same MessagePack wire format (ADR-004). The only differences are framing and connection lifecycle. Optional transports are gated behind Cargo feature flags:

| Transport | Module | Feature Flag | Key Characteristics |
|-----------|--------|-------------|-------------------|
| WebSocket (native relay) | `native/` | Always enabled | Mandatory baseline. Single bidirectional channel, `ref_id` correlation, 30s PING/PONG. |
| QUIC | `quic/` | `quic` | Per-operation streams. 0-RTT resumption. Connection migration. No PING/PONG. Uses `quinn`. |
| WebTransport | `webtransport/` | `webtransport-wasm` | Browser QUIC equivalent. HTTP/3 + WebTransport API. Falls back to WebSocket. |
| UDP/DTLS | `udp/` | `udp` | Constrained devices. DTLS 1.3 datagrams. No SUBSCRIBE (poll via QUERY). |
| CoAP-over-DTLS | `coap/` | `coap` | IoT interop. CoAP (RFC 7252) framing. CoAP Observe (RFC 7641) for best-effort subscription. |

Each optional transport module uses `#[cfg(feature = "...")]` for conditional compilation. The relay server's multi-transport listener in `native/server.rs` conditionally starts each listener. The relay advertises available transports in `.well-known/scp` under `relay_config.transports`.

**Relay shared state:** All transport handlers (WebSocket, QUIC, WebTransport, UDP/DTLS) share the same subscription registry, blob storage, rate limiters, and delivery jitter configuration. A subscription created via QUIC is visible to WebSocket queries and vice versa.

**Fallback chains:**
- Native clients: QUIC → WebSocket (probe QUIC first, 3s timeout).
- Browser clients: WebTransport → WebSocket (transparent to callers).
- Constrained: UDP/DTLS only (poll-based, no fallback).

---

## 3. Language Binding Design

**Agent-first design criterion (governs every binding).** The SDK's primary author is an LLM, so first-pass LLM authorability is *the* design criterion for the public API — not idiomatic-language-for-its-own-sake. Every developer-facing construction entry point (Node, Relay, `host_site`, Context, Identity) is one flat named-field config object plus one entry function, with an **identical shape across all five bindings**: required choices are required fields (often enums), consequential choices are enums rather than booleans, and there are no silent security defaults. This is the **Agent-first API design** builder tenet (AGENTS.md). Per "enforce mechanically," the tenet is enacted by artifacts and tooling, not prose: the rules live in `.docs/standards/construction.md`, the decision and rejected alternatives in ADR-052, and a structural check (plus the `EncryptedStorage` compile-time split and its structural test) holds the line. See §2.5 — the config object is the initializer through which the injected subsystems flow, so this criterion does not weaken injection-through-initializers; it is its developer-facing surface.

### 3.1 Python SDK (Primary — Agent Ecosystem)

The Python SDK is the most critical binding. The agent ecosystem is Python. If the Python SDK is awkward, SCP fails.

**Design principles:**
- Pythonic. async/await. Type hints. No Rust concepts leaking through.
- `pip install scp-python` installs a wheel with the Rust binary embedded (via maturin/PyO3).
- Users on a platform and CPython minor a wheel covers need no Rust toolchain. The supported floor is CPython 3.10, and the release wheels cover CPython 3.10-3.13 (ADR-013, the PyO3 bridge layer, in `.docs/adrs/phase-3.md`; the Python row of `.docs/standards/python.md` §Toolchain).

**The 20-line agent:**

```python
import scp

# One SCP instance; its storage argument is encrypted (ADR-052, acceptance criterion 9)
instance = scp.SCP(storage=storage)

# Create an identity: IdentityConfig carries custody, next_set, next_threshold and profile
created = await instance.identity_create(config, signers)
identity = created.identity

# Create a context
ctx = await instance.create_context(
    creator=identity,
    ceiling=["messaging", "outlet_invocation"],
    outlets=[scp.Outlet("assistant", schema={"query": "string"})],
)

# Agent sends a message
await ctx.send("Hello from Python")

# Agent invokes an outlet
result = await ctx.invoke("assistant", {"query": "help me"})
```

**MCP server in Python (expose SCP agent to any AI model):**

```python
import scp
from scp.mcp import serve_mcp

instance = scp.SCP(storage=storage)
identity = await instance.identity_load(identifier)

# Start an MCP server that exposes all SCP contexts as tools
server = await serve_mcp(identity, host="localhost", port=8080)
# Any MCP client (Claude, GPT, etc.) can now connect and see:
#   context_a/send_message
#   context_a/guide_assistant
#   context_b/schedule_meeting
# The model calls these as normal MCP tools.
# SCP handles identity, encryption, trust, transport.
```

**LangChain integration:**

```python
from langchain.tools import BaseTool
from scp.integrations.langchain import SCPToolkit

# Create SCP toolkit for LangChain agent
toolkit = SCPToolkit(identity=my_identity, contexts=[ctx_a, ctx_b])

# Returns LangChain-compatible tools for each SCP context outlet
tools = toolkit.get_tools()

# Use with any LangChain agent
agent = create_react_agent(llm, tools)
agent.invoke({"input": "Schedule a meeting with Bob"})
```

**PyO3 bridge layer:**

```
Python (scp_sdk/)              PyO3 (crates/scp-ffi/pyo3/)  Rust (scp-core/)

scp.identity_create()    →    PyScp::identity_create() →    IdentityRegistry::create()
scp.Context.create()     →    py_context_create()      →    Supervisor::create_context()
ctx.send()               →    py_context_send()        →    Context::send()
ctx.invoke()             →    outlet_invoke()          →    Context::invoke_outlet()
```

PyO3 handles the Rust↔Python boundary: async (tokio↔asyncio), error conversion (Result↔Exception), type mapping (structs↔dataclasses). The Python layer adds ergonomics (method chaining, context managers, iterators) without reimplementing logic.

### 3.2 TypeScript SDK (Web + Node)

```typescript
import { SCP } from '@limn-works/scp-ts';

// Node.js / Deno
const scp = new SCP(storage); // encrypted instance storage
const { identity } = await scp.identityCreate(config, signers);
const ctx = await scp.createContext({
  creator: identity,
  ceiling: ['messaging'],
});
await ctx.send('Hello from TypeScript');

// Browser
// Same API, but the browser build runs the protocol in-tab over shared
// scp-mls code (ADR-057): keys stay on-device and the browser executes its
// own MLS/participant steps in wasm. A remote thin client to a server-side
// scp-node (keys node-held) remains an opt-in custodial secondary mode.
```

TypeScript uses napi-rs for in-process use on Node.js/Bun (Rust → native addon). The browser target runs the protocol in-tab over shared `scp-mls` code compiled to wasm32 (ADR-057) — an in-browser participant client with keys on-device; a remote custodial thin client to a server-side `scp-node` remains an opt-in secondary mode.

### 3.3 Swift SDK (iOS/macOS)

```swift
import SCP

let scp = try await SCP.create(storage: storage) // encrypted instance storage
let identity = try await scp.identityCreate(config: config, signers: signers).identity

let quest = try await scp.createContext(
    creator: identity,
    ceiling: [.messaging, .outletInvocation, .media],
    outlets: [guideAssistant, stepTracker],
    metadata: .init(name: "Thai Cooking Quest", isPublic: true)
)

// AI guide agent joins the context
try await quest.addMember(guideAgent, role: "guide")

// User's agent invokes the guide
let advice = try await quest.invoke("guide_assistant", input: ["query": "where to start?"])
```

Swift bindings are generated by UniFFI from Rust. Swift-specific ergonomics (Combine publishers, SwiftUI integration) are added in a thin Swift wrapper layer.

### 3.4 Future Community SDKs

Go, C#, and Java SDKs are not currently implemented. The scaffolding directories (`bindings/go/`, `bindings/csharp/`, `bindings/java/`) were removed in #304 — they contained README-only placeholders with no library source. Community SDKs for additional languages may be added in the future via a C ABI bridge (cbindgen). The same trait conformance suites (storage, key custody) would apply through the cbindgen bridge.

---

## 4. Build Phases

### 4.0 Definition: Functioning Network

The per-phase Build and Test lists below divide the work into phases. This section states the end-to-end criterion those phases build toward.

A functioning SCP network means two or more nodes can:

1. Start and discover each other via relay
2. Create and resolve identities (with device attestation where available)
3. Create contexts with governance policies
4. Join/leave contexts with MLS-backed encryption
5. Exchange encrypted messages end-to-end through SDK bindings
6. Enforce governance mechanically (ceiling, promotion, roles, UCAN)
7. Persist all state across restarts
8. Discover contexts, agents, and capabilities
9. Operate broadcast contexts with per-author sender keys
10. Block/unblock members with sender key denial + state destruction
11. Recover from key compromise
12. Sync after offline periods

Every capability above must work through at least one SDK binding (Python).

The definition above is copied unchanged from the "Definition: Functioning Network" section of the production-readiness execution plan, whose current-state section is dated 2026-03-08. No other tracked file stated the definition. The rest of that plan tracked the production-readiness backlog issue by issue, so the change that deleted the plan moved this definition here. `git log --diff-filter=D --name-only -- '.docs/prod-readiness-*'` finds the commit that deleted the plan.

### Phase 1: Crypto Proof

**Goal:** Prove the crypto stack works. Two Rust processes exchange encrypted messages through a local SCP relay.

```
Build:
  • scp-core/crypto/ — MLS wrapper (OpenMLS), UCAN (native implementation)
  • scp-core/envelope/ — SCP envelope creation, signing, verification
  • scp-core/identity/ — identity inception and key-event log composition (`09-security-model.md` §9.7.4.2)
  • scp-core/clock.rs — Clock trait + SystemClock (§16.3)
  • scp-transport/native/ — SCP native relay adapter (single relay)
  • scp-transport/native/storage.rs — BlobStorage trait (§17.1)
  • scp-platform/testing/ — In-memory key storage (delete_prefix, exists — §17.2)
  • scp-core/store/ — Skeleton ProtocolRepository (§17.4)
  • scp-mls/provider.rs — InMemoryMlsProvider, which refuses to store the MLS signer (§17.9)
  • scp-testing/ — Network simulation harness (§16): InMemoryRelay, InMemoryTransport,
    SimulatedClock, ScenarioBuilder, assertion library, trait conformance macros, presets

Test:
  • Process A creates MLS group, encrypts message, publishes to local SCP relay
  • Process B subscribes, receives, decrypts
  • Relay has no idea what's inside
  • Network simulator: N-party scenarios with fault injection, suppression detection,
    equivocation detection, and deterministic time control (§16.13.1-6)
  • Trait conformance suites pass for all in-memory implementations (§16.12)
  • MLS crypto state roundtrips through the snapshot blob, and capture and restore
    refuse a stored signer (§17.9.1)
  • Assertion library meta-tests: each assert_* function (§16.10) verified against
    known-good inputs (should pass) and known-bad inputs (should return correct error
    variant). Prevents silent assertion bugs from masking protocol failures.
  • All §16.11 preset scenarios build and produce deterministic results with fixed seeds

Deliverable: ~500 lines of Rust. Two terminals exchanging encrypted messages.
  scp-testing harness verified by meta-tests before protocol tests depend on it.
```

### Phase 2: Context + Transport

**Goal:** Full context lifecycle over real SCP relays.

```
Build:
  • scp-core/context/ — create, join, leave, close state machine
  • scp-core/context/ — role assignment, capability ceiling enforcement
  • scp-core/context/ — outlet registration and invocation
  • scp-core/event_log/ — Merkle tree, append, prove, verify
  • scp-core/store/ — Full ProtocolRepository with all domain methods (§17.4)
  • scp-platform/ — SqliteStorage (bundled-sqlcipher, WAL mode — §17.6)
  • scp-platform/ — FilesystemStorage (§17.6)
  • scp-transport/ — transport abstraction trait
  • scp-transport/native/ — production SCP relay pool, multi-relay
  • scp-transport/native/ — SqliteBlobStore, RedbBlobStore (§17.7)
  • scp-transport/websocket/ — direct device-to-device (for testing)
  • scp-core/context/ — ContextMode::Broadcast (§5.14): per-author AES-256-GCM keys,
    BroadcastEnvelope, author/subscriber roles, public routing_id = SHA-256(context_id),
    open and gated subscriber registration, TTL enforcement for broadcast contexts

Test:
  • Two devices create context, exchange messages, invoke outlets
  • Role enforcement: member can't do admin things
  • Event log integrity verification
  • Multi-relay delivery (send to 3 relays, receive from any)
  • Context state persists across process restarts (SqliteStorage)
  • ProtocolRepository integration tests: lifecycle, nonces, event range queries (§17.13)
  • All new Storage/BlobStorage adapters pass conformance suites
  • Block enforcement: assert_block_enforced (§16.10.6) — sender key rotation
    prevents blocked identity from decrypting, other members unaffected
  • Broadcast mode: author publishes broadcast-key-encrypted content, subscriber
    requests key and decrypts, author key epoch rotation on block events,
    open vs. gated subscriber registration, public routing_id derivation
  • Pseudonym unlinkability: assert_pseudonym_unlinkability (§16.10.5) — routing IDs
    across contexts are cryptographically unlinkable

Deliverable: Two devices with full context lifecycle over real SCP relays.
  Persistent storage for all protocol state.
```

### Phase 3: Python SDK + MCP

**Goal:** `pip install scp-python` works. Agents can use SCP from Python. MCP bridge works.

```
Build:
  • crates/scp-ffi/pyo3/ — PyO3 bridge layer
  • bindings/python/ — Pythonic wrappers, async, type hints
  • scp-mcp/server.rs — SCP agent as MCP server
  • scp-mcp/client.rs — SCP agent as MCP client
  • scp-core/crypto/ucan/ — basic UCAN validation (full 4-layer trust is later)
  • Build infrastructure: maturin for Python wheel builds

Test:
  • `pip install scp-python` on clean Python venv
  • 20-line agent script works
  • MCP server exposes SCP outlets to Claude/GPT
  • Integration test: LangChain agent using SCP outlets
  • FFI conformance: storage_conformance!() and key_custody_conformance!() pass
    through PyO3 bridge — verifies the FFI layer doesn't corrupt trait contracts

Ship:
  • PyPI: scp-python v0.1.0
  • GitHub: open source the repo
  • Documentation: quickstart, API reference, examples

Deliverable: Working Python SDK on PyPI. Open source. Agents can use SCP.
```

### Phase 4: Trust + TypeScript

**Goal:** Full trust model, advanced context policies, TypeScript SDK.

```
Build:
  • scp-core/trust/ — four-layer evaluation, behavioral records
  • scp-core/context/ — advanced memory scope policies (basic TTL enforcement is Phase 2)
  • scp-core/discovery/ — outlet-interface discovery (§6.2.2)
  • scp-core/discovery/scope.rs — scope registration tools: ScopeRegistry, validate_scope_name, scope_register/lookup/deregister (§22.3.5, ADR-043)
  • scp-core/provenance/ — data provenance tagging
  • crates/scp-ffi/uniffi/ — UniFFI definitions (prepares Swift/Kotlin)
  • bindings/typescript/ — TypeScript SDK (napi-rs for Node/Bun; browser = in-tab client over scp-client-wasm, keys on-device, per ADR-057)

Test:
  • Key destruction: SimulatedClock advance triggers context expiry (§16.3),
    verify ephemeral context keys are unrecoverable via MLS group state query
  • Advanced memory scope: governance-driven memory scope policy changes, nested context
    TTL inheritance, memory scope enforcement across multi-parent children
  • Trust evaluation: behavioral records persisted via ProtocolRepository, trust scores
    affect context admission decisions, tested through N-party simulation
  • Discovery: outlet-interface discovery (§6.2.2) returns correct results across
    contexts with different capability ceilings
  • TypeScript: same test suite as Python, in TypeScript

Ship:
  • PyPI: scp-python v0.2.0 (with trust model)
  • npm: @limn-works/scp-ts v0.1.0

Deliverable: Trust model works. TypeScript SDK ships. Two languages supported.
```

### Phase 5: Platform Adapters + Swift + Reference App

**Goal:** iOS SDK, reference app integration, real-time media transport.

```
Build:
  • bindings/swift/Sources/SCP/Platform/ — Keychain, App Attest, APNs, SQLCipher
  • bindings/swift/ — UniFFI-generated + Swift ergonomics layer
  • scp-media/ — WebRTC adapter, MLS key export for DTLS-SRTP (§10.9.1), signaling via context messages
  • Reference app integration: quests as contexts, AI guide as agent

Test:
  • iOS app creates identity with its key seeds in the Keychain (17-persistence-and-storage.md §17.8)
  • Apple platform conformance: key_custody_conformance!(), attestation_conformance!(),
    push_conformance!() pass for Keychain/App Attest/APNs adapters (§16.12.3-5)
  • Quest runs as SCP context
  • End-to-end: Python agent ↔ Swift app via SCP
  • Media: voice/video call between two context members, keys derived from MLS group state
  • PostgresBlobStore, S3BlobStore pass blob_store_conformance!() (§16.12.6, §17.7)

Ship:
  • Swift package
  • Reference app beta with SCP
  • Media transport with WebRTC

Deliverable: Reference app runs on SCP. Cross-platform: Python ↔ Swift ↔ TypeScript. Real-time media via delegated WebRTC transport.
```

### Phase 6: Scale + Harden

```
Build:
  • bindings/kotlin/scp-kt-android/ — Keystore, Play Integrity, FCM
  • bindings/kotlin/ — UniFFI-generated
  • Offline/sync strategy
  • Event log pruning/checkpointing
  • Performance optimization
  • Security audit
  • Governance models beyond single-admin — DONE: GovernanceEngine trait with SingleAdmin,
    Threshold (M-of-N), Majority, and Unanimity models (ADR-031, SCP-129–133)
  • Fuzzing infrastructure — DONE: standalone fuzz/ crate, 27 targets across 4 tiers,
    nightly + weekly CI campaigns (ADR-045, PRs #1643–1645)

Test:
  • Load testing: 1000 SimulatedIdentity instances in scp-testing simulator,
    deterministic seed, measuring MLS group operation latency and memory
  • Android platform conformance: key_custody_conformance!(), attestation_conformance!(),
    push_conformance!() pass for Keystore/Play Integrity/FCM adapters (§16.12.3-5)
  • Event log pruning correctness: pruned logs still verify, Merkle proofs for
    surviving events remain valid, checkpointed roots match pre-prune roots
  • Security: penetration testing, formal verification of crypto flows
  • Cross-platform conformance: all five language SDKs (Rust, Python, TypeScript,
    Swift, Kotlin) pass trait conformance suites through their respective FFI layers
  • Fuzzing (parser safety + security invariants): 19 libFuzzer targets covering all
    three trust boundaries (B1 relay wire, B2 post-MLS content, B3 resolution/discovery);
    security invariants I1–I10 catalogued in fuzz/README.md; nightly CI runs T1 (15 min)
    and T2 (5 min) targets; weekly Saturday deep-fuzz runs T1 under ASan (2 h each);
    per-PR fuzz-build check catches compilation breakage without running the fuzzer.
    See ADR-045 and fuzz/README.md.
```

#### Testing pyramid

```
  Integration / E2E tests    ← behavioral correctness across components (scp-testing harness)
  Fuzz targets               ← parser safety + security invariants at trust boundaries
  Property tests (proptest)  ← algebraic properties of individual types
  Unit tests                 ← local function correctness
```

The fuzz layer occupies a distinct position between integration tests and property tests.
It targets the protocol's external trust boundaries — the relay wire format (B1), post-MLS
plaintext (B2), and resolution inputs (B3) — where remote adversaries control the input.
Proptest verifies algebraic properties of already-parsed, trusted types. The two are
complementary: proptest catches logic bugs, fuzzing catches parsing bugs.

The 19 fuzz targets are organized into four tiers (ADR-045): T1 wire parsers (raw bytes +
dicts), T2 content trust boundaries (raw bytes + dicts), T3 invariant/differential (mix
of raw bytes and `Arbitrary`), and T4 deep validation (structured `Arbitrary` with real
cryptographic material). The invariant catalog I1–I10 is the governance artifact: every
target maps to one or more invariants; adding, weakening, or removing an invariant requires
human approval.

---

## 5. Infrastructure Decisions

### Design Principle: The Protocol Requires No Operator

The protocol is designed so that no entity — including Limn — needs to run infrastructure for it to function. SCP must work with zero Limn involvement. Limn may choose to operate infrastructure (relays, registries, documentation) for convenience or ecosystem bootstrapping, but the protocol cannot depend on this. If Limn disappeared tomorrow, SCP must continue to function exactly as designed.

This is a hard requirement, not an aspiration. Every protocol mechanism must be evaluated against: "does this work if no one runs centralized infrastructure?"

### What The Protocol Requires (None of It From Limn)

| Infrastructure | Who runs it | Why it works without Limn |
|---|---|---|
| Transport relays | Users, communities, anyone | SCP native relay is trivially self-hostable. Existing infrastructure (Nostr relays, Hyperswarm, libp2p, Matrix homeservers) also works. Multiple transports, no single dependency. |
| Identity resolution | The SCP node network and the node list, which the node-list context's operators sign | Every node is untrusted and signs nothing, and a verifier recomputes the identifier from the inception bytes, so **correctness** rests on no node and any node substitutes for any other. **Reaching a first contact** is the one exception: a party holding no baseline for an identifier obtains the chain from at least `FIRST_CONTACT_FLOOR` distinct URLs of the node list, each read to exhaustion, and a node outside that list counts for nothing (`09-security-model.md` §9.7.4.2 R11). The SDK ships a pointer to the node-list context and no list; Limn governs that context and curates the list, and a party accepts a list record only under the record signatures of that context's operators (`09-security-model.md` §9.6.3). **This row depends on Limn in one respect:** a party keeps the list it last accepted if Limn stops, and a party that has never fetched the list reaches no first contact once no bootstrap node the pointer names serves the record. |
| SDK packages | PyPI, npm, crates.io | Standard open-source package distribution. Forkable. |
| Key storage | User devices | Secure Enclave, Android Keystore, WebCrypto. On-device. |

### What Does Not Exist In The Protocol

| Non-infrastructure | Why |
|---|---|
| Central relay | No privileged relay. Every relay is untrusted, and any relay substitutes for any other on the correctness of a resolution; the community relay list is privileged for a first contact alone, under the row above. |
| User database | An identifier is the digest of an inception event its holder composed. No registry of users. |
| Key server | Keys are in hardware security modules on user devices. |
| Application server | Apps are client-side. SDK handles everything. |
| Identity provider | Identities are self-issued. No sign-up, no approval. |
| Certificate authority | The identifier is the digest of the inception event that fixes the root set, so the binding is self-certifying. No CA chain. |

---

## 6. Technical Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| OpenMLS immaturity | Medium | High | OpenMLS is the most mature MLS library in Rust but may have edge cases. Fallback: mls-rs. Both are active. |
| PyO3 async complexity | Medium | Medium | Rust async (tokio) ↔ Python async (asyncio) bridging is tricky. Mitigate with synchronous Python API as fallback. |
| Key-event-log implementation | Medium | High | SCP writes its own byte layouts under the canonical hash construction rather than adopting an external encoding, so no third-party library gates it. The risk is byte divergence between bindings, which the known-answer vectors of `25-test-vectors.md` §25.26 pin. |
| Browser key custody | Low | Medium | Browser clients run the protocol in-tab over shared `scp-mls` code (ADR-057), so keys are on-device: the browser uses WebCrypto-backed custody (non-extractable keys) and holds its own MLS state and event log, rather than a server-side `scp-node` holding them. There is no browser Secure Enclave, so on-device key protection rests on the WebCrypto/IndexedDB substrate; a remote custodial thin client (node-held keys) remains an opt-in secondary mode. |
| Transport adapter availability | Low | Low | SCP native relay is canonical and purpose-built. Multiple adapter options (Nostr, Hyperswarm, libp2p, Matrix, etc.) provide redundancy. No single-transport dependency. |
| MLS group state sync (offline) | High | High | Offline members accumulate pending proposals. Extended offline (days) may require group state reset. This is the hardest unsolved problem. |

---

## 7. Decision Summary

| Decision | Choice | Rationale |
|---|---|---|
| Ship order | SDK before app | Agents are the killer app. Demand is proven (Moltbook 2.6M). |
| First binding | Python (PyO3) | Agent ecosystem is overwhelmingly Python. |
| Second binding | TypeScript (napi-rs) | Node/Bun in-process; browser = in-tab client over shared scp-mls, keys on-device (ADR-057). |
| Third binding | Swift (UniFFI) | iOS/macOS apps. |
| Core language | Rust | Crypto libraries, performance, cross-platform via FFI. |
| Identity substrate | Inception-derived identifier over a key-event log (ADR-063) | Self-certifying, decentralized, rotation without rename, no server dependency. Modelled on KERI. |
| Identity seam | `IdentityBackend`, sealed, implemented by `NodeNetwork` | A `did:scp` facade stays optional and unbuilt behind it, foreclosed by nothing (ADR-063). The bridge instance's identity registry owns the one `NodeNetwork` (`03-identity.md` §3.10.10). |
| Group encryption | MLS (OpenMLS) | O(log n) removal, forward secrecy, clean key destruction. |
| Transport | SCP native relay (canonical) + adapters | No dependency on any single transport. SCP native relay is simplest reference. Adapters: Nostr, Matrix, Holepunch/Hyperswarm, libp2p, WebSocket, WebRTC, QUIC, BLE, Tor, I2P, SSB, MQTT, NATS, ZeroMQ, Yggdrasil, cjdns. |
| Capability tokens | UCAN (native impl) | Per-agent, per-context, per-capability, revocable. Native implementation using the `p256` crate + serde_json. |
| Spec status | Ships with SDK, iterates | Don't wait for perfect spec. Working code first. |
| Infrastructure owned | Almost nothing | Identity resolves over SCP relays, which anyone self-hosts. Everything else is existing or user-owned. |
| MCP integration | SCP agent as MCP server | Every MCP-compatible model works with SCP. Zero model-side integration. |

---

## 8. What This Document Does Not Cover

- **Specific API signatures.** See sketch.md for API surfaces (§1–§14) and security APIs (§16).
- **Protocol semantics.** See .docs/specs/ for the full protocol design.
- **Cryptographic security model.** See .docs/specs/ 09 §9.5–§9.15 for the full security specification (MITM prevention, replay prevention, relay threat model, key lifecycle, forward secrecy, PCS, compromise recovery). See planning-session-05.md for the security design rationale.
- **Technology selection rationale.** See planning-session-04.md for why MLS over Sender Keys. Its identity-method rationale is superseded by ADR-063, the inception-derived key-event-log identity substrate.
- **Context extension design.** See planning-session-03.md for the Moltbook analysis and context extension design (TTL, memory scope, templates).
- **Adapter trait definitions.** See planning-session-04.md for full Rust trait definitions.
- **Deployment operations.** Undesigned. Needed before launch. (Governance is designed — see ADR-031, GovernanceEngine trait with SingleAdmin, Threshold, Majority, and Unanimity models.)
- **Pricing/business model.** Out of scope for this document.
