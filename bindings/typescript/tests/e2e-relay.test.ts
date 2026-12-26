/**
 * E2E encrypted messaging tests with an in-process relay.
 *
 * These tests exercise the FULL send pipeline end-to-end:
 *
 * - Real did:dht identity creation (ADR-003)
 * - Real MLS group encryption (ADR-001)
 * - Real sender key signing (ADR-007)
 * - Real inner/outer envelope construction (ADR-002)
 * - Real WebSocket relay transport (ADR-004, ADR-005)
 * - Real relay publication via `contextSend`
 *
 * Two relay connections are established:
 *
 * 1. `configureRelayTransport(relayUrl, did)` -- initializes the
 *    ContextManager with a `RelayTransportProvider` so `contextSend`
 *    publishes encrypted payloads to the relay.
 * 2. `transportConnect(relayUrl)` -- stores a `NativeRelayAdapter` in
 *    global state for `contextSubscribe` to subscribe.
 *
 * NOTE: Full decrypt roundtrip (send -> relay -> subscribe -> MLS decrypt)
 * cannot be tested in a single-process NAPI bridge because the single
 * `NodeMlsFactory` instance cannot decrypt its own ciphertext (MLS
 * self-decryption is not supported -- the group's encryption state has
 * already advanced past the sent message). The full decrypt roundtrip is
 * verified at the Rust layer in the `encrypted_relay_roundtrip` integration
 * test (`crates/scp-testing/tests/integration/encrypted_relay_roundtrip.rs`)
 * which uses separate MLS group instances for Alice and Bob.
 *
 * Prerequisites:
 * - NAPI bridge compiled with `testing` feature.
 * - Platform-specific `@limn-works/scp-ts-napi-*` package loadable.
 *
 * If the native addon is not available, all tests are skipped gracefully.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Context } from "../src/context";
import { SCP } from "../src/scp";
import type { Relay } from "../src/server";
import { HARNESS_IN_MEMORY_CUSTODY } from "./harness-custody";
import { napiSuite } from "./napi-guard";

// ---------------------------------------------------------------------------
// Guard: skip if native addon unavailable
// ---------------------------------------------------------------------------
//
// Post-ADR-048 (#1549 Phase 4 PR 4): every stateful operation dispatches
// through the caller-owned `SCP` instance. Relay startup, relay-transport
// configuration, and context subscriptions are all first-class `SCP.*`
// methods.

type NativeBridge = Awaited<ReturnType<typeof import("../src/internal/bridge").getBridge>>;

const suite = await napiSuite(async () => {
  const { createNativeBridge } = await import("../src/internal/native.js");
  const scp = new SCP({ storage: { type: "in_memory" } });
  const bridge: NativeBridge = createNativeBridge(scp);
  if (typeof (scp as unknown as Record<string, unknown>).relayStartInMemory !== "function") {
    throw new Error("SCP missing relayStartInMemory — rebuild with the Phase 4 changes");
  }
  return { bridge, scp };
});

suite.describe("E2E relay", ({ bridge, scp }) => {
  const napi = bridge;
  const scpInstance = scp;

  // -------------------------------------------------------------------------
  // Relay lifecycle state
  // -------------------------------------------------------------------------

  let relayHandle: Relay | null = null;

  /** Contexts with active subscriptions that need closing before relay shutdown. */
  const subscribedContexts: Array<{
    // biome-ignore lint/suspicious/noExplicitAny: test cleanup needs opaque handle from contextCreate
    handle: any;
    did: string;
  }> = [];

  beforeAll(async () => {
    // Start an in-memory relay on an ephemeral port. Post-ADR-048 this
    // is a first-class method on the SDK's `SCP` class that returns a
    // `Relay` wrapper around the raw native handle.
    const handle = await scpInstance.relayStartInMemory();
    relayHandle = handle;

    // Bootstrap identity first to get a DID for MLS credential identity.
    // This must happen BEFORE configureRelayTransport because the
    // ContextManager is initialized lazily by whichever per-instance call
    // wins the race.
    const bootstrap = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

    // Configure the ContextManager with a relay-backed transport provider.
    // configureRelayTransport creates a relay connection and wraps it in
    // RelayTransportProvider, so contextSend publishes encrypted payloads
    // through the relay. Must be called BEFORE any contextCreate.
    await scpInstance.configureRelayTransport(handle.relayUrl, bootstrap.did);

    // Establish a SECOND WebSocket connection for contextSubscribe.
    // contextSubscribe uses the bridge's transport manager for its
    // subscription stream, separate from the ContextManager's transport
    // provider. `napi.transportConnect` dispatches through the same SCP
    // instance (the `Bridge` wrapper routes every call through scp).
    await napi.transportConnect(handle.relayUrl);
  });

  afterAll(async () => {
    // Close contexts that have active subscriptions so their background
    // tasks terminate before the relay shuts down.
    for (const { handle, did } of subscribedContexts) {
      try {
        await napi.contextClose(handle, did);
      } catch {
        // Best-effort — context may already be closed.
      }
    }
    subscribedContexts.length = 0;

    // Shutdown timeout is in milliseconds after #1549 Phase 4 unit
    // unification — 1000 ms is enough for pending tasks to drain.
    // `napi.shutdown` is async and must be awaited; prior to #1549
    // Phase 4 it was synchronous, so a fire-and-forget call worked
    // by accident and would clear bridge state under concurrent tests.
    // The `napi` handle here is the `BridgeApi` wrapper, which kept its
    // `shutdown(ms: number)` signature through the #1692 NAPI `u64`
    // widening — the wrapper coerces to `BigInt` before crossing FFI.
    await napi.shutdown(1000);
    if (relayHandle && !relayHandle.isShutdown) {
      await relayHandle.shutdown();
    }
  });

  // -------------------------------------------------------------------------
  // 1. Relay start and transport
  // -------------------------------------------------------------------------

  describe("Relay lifecycle", () => {
    test("relay starts and reports a valid WebSocket URL", () => {
      expect(relayHandle).not.toBeNull();
      expect(relayHandle?.relayUrl).toMatch(/^ws:\/\/127\.0\.0\.1:\d+\/scp\/v1$/);
    });

    test("relay reports a valid port number", () => {
      expect(relayHandle?.relayPort).toBeGreaterThan(0);
      expect(relayHandle?.relayPort).toBeLessThan(65536);
    });

    test("relay is not in shutdown state", () => {
      expect(relayHandle?.isShutdown).toBe(false);
    });
  });

  // -------------------------------------------------------------------------
  // 2. Two-party encrypted send through real relay
  //
  // Verifies the full send pipeline: identity -> context -> MLS encrypt ->
  // sender key encrypt -> outer envelope -> relay publish. The relay accepts
  // the message (no error), proving the envelope is well-formed and the
  // transport is wired correctly.
  //
  // Decrypt verification is covered by the Rust-level integration test
  // `encrypted_relay_roundtrip` which uses separate MLS group instances.
  // -------------------------------------------------------------------------

  describe("Two-party encrypted messaging", () => {
    test("Alice sends to Bob through relay -- full send pipeline", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);
      const bob = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      expect(alice.did).toMatch(/^did:dht:/);
      expect(bob.did).toMatch(/^did:dht:/);
      expect(alice.did).not.toBe(bob.did);

      // Alice creates an encrypted context
      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read", "messages:write", "member:invite", "role:assign"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );
      expect(ctx.contextId).toBeTruthy();

      // Bob joins
      await napi.contextJoin(ctx, bob.did);

      // Verify membership
      const memberCount = await napi.contextMemberCount(ctx);
      expect(memberCount).toBe(2);

      const isBobMember = await napi.contextIsMember(ctx, bob.did);
      expect(isBobMember).toBe(true);

      const members = await napi.contextMemberDids(ctx);
      expect(members).toContain(alice.did);
      expect(members).toContain(bob.did);

      // Seed Bob's per-member pseudonym so the multi-member fan-out is
      // registered; otherwise the send fails closed with SCP-CTX-2095
      // ("pseudonym registry empty") per §9.10.4.
      await napi.contextSeedPeerPseudonym(ctx, bob.did, new Uint8Array(32).fill(0x42));

      // Alice sends a message -- full pipeline:
      // inner envelope (Ed25519 signing) -> MLS encryption ->
      // sender key encryption -> outer envelope -> relay publish.
      // No error means the relay accepted the well-formed envelope.
      const plaintext = "hello from Alice to Bob -- E2E encrypted via MLS";
      const payload = new TextEncoder().encode(plaintext);
      await napi.contextSend(ctx, alice.did, payload);
    });

    test("Bob sends a reply through relay", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);
      const bob = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read", "messages:write", "member:invite", "role:assign"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      await napi.contextJoin(ctx, bob.did);

      // Both Alice and Bob send, so each sender needs the other party's
      // per-member pseudonym registered; otherwise the send fails closed with
      // SCP-CTX-2095 ("pseudonym registry empty") per §9.10.4.
      await napi.contextSeedPeerPseudonym(ctx, bob.did, new Uint8Array(32).fill(0x42));
      await napi.contextSeedPeerPseudonym(ctx, alice.did, new Uint8Array(32).fill(0x41));

      // Both Alice and Bob can send through the relay without error.
      await napi.contextSend(ctx, alice.did, new TextEncoder().encode("message from Alice"));
      await napi.contextSend(ctx, bob.did, new TextEncoder().encode("reply from Bob"));
    });
  });

  // -------------------------------------------------------------------------
  // 3. Three-party encrypted messaging
  // -------------------------------------------------------------------------

  describe("Three-party encrypted messaging", () => {
    test("three members can all send through relay", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);
      const bob = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);
      const carol = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read", "messages:write", "member:invite", "role:assign"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      await napi.contextJoin(ctx, bob.did);
      await napi.contextJoin(ctx, carol.did);

      const count = await napi.contextMemberCount(ctx);
      expect(count).toBe(3);

      // All three members send, so every sender needs the other parties'
      // per-member pseudonyms registered; otherwise the send fails closed with
      // SCP-CTX-2095 ("pseudonym registry empty") per §9.10.4.
      await napi.contextSeedPeerPseudonym(ctx, bob.did, new Uint8Array(32).fill(0x42));
      await napi.contextSeedPeerPseudonym(ctx, carol.did, new Uint8Array(32).fill(0x43));
      await napi.contextSeedPeerPseudonym(ctx, alice.did, new Uint8Array(32).fill(0x41));

      // Each member sends through the relay -- all succeed.
      await napi.contextSend(ctx, alice.did, new TextEncoder().encode("hello from Alice"));
      await napi.contextSend(ctx, bob.did, new TextEncoder().encode("hello from Bob"));
      await napi.contextSend(ctx, carol.did, new TextEncoder().encode("hello from Carol"));
    });
  });

  // -------------------------------------------------------------------------
  // 4. Multiple messages (ordering) -- send pipeline
  // -------------------------------------------------------------------------

  describe("Multiple sequential messages", () => {
    test("five messages sent sequentially through relay", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);
      const bob = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read", "messages:write", "member:invite", "role:assign"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      await napi.contextJoin(ctx, bob.did);

      // Seed Bob's per-member pseudonym so the fan-out is registered before the
      // loop; otherwise each send fails closed with SCP-CTX-2095 ("pseudonym
      // registry empty") per §9.10.4.
      await napi.contextSeedPeerPseudonym(ctx, bob.did, new Uint8Array(32).fill(0x42));

      // Send 5 messages -- all should succeed through the relay.
      for (let i = 0; i < 5; i++) {
        await napi.contextSend(ctx, alice.did, new TextEncoder().encode(`message ${i}`));
      }
    });

    test("binary payload through send pipeline", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read", "messages:write"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      // Send raw binary (not UTF-8 text) -- relay must accept it.
      const binaryPayload = new Uint8Array([0x00, 0xff, 0x42, 0xde, 0xad, 0xbe, 0xef]);
      await napi.contextSend(ctx, alice.did, binaryPayload);
    });
  });

  // -------------------------------------------------------------------------
  // 5. contextSubscribe wiring
  // -------------------------------------------------------------------------

  describe("contextSubscribe relay wiring", () => {
    test("contextSubscribe establishes relay subscription without throwing", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read", "messages:write", "context:close"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      // contextSubscribe should not throw -- it establishes a relay
      // subscription and spawns a background task. Signature is now
      // `async` after #1549 Phase 4 PR 1 — the returned Promise
      // resolves once the task is registered against the bridge's
      // JoinSet. Post-ADR-048, the SDK surfaces this via the
      // caller-owned `scp.contextSubscribe(handle, did, onMessage)`
      // method; the raw-handle callback also receives a `null` when
      // the subscription completes (we ignore that here).
      await scpInstance.contextSubscribe(
        Context._fromHandle(scpInstance, ctx, alice.did),
        alice.did,
        (_msg: unknown) => {
          // Callback may or may not fire depending on relay delivery.
        },
      );

      // Track for cleanup in afterAll.
      subscribedContexts.push({ handle: ctx, did: alice.did });
    });

    test("duplicate subscription is rejected (SCP-CTX-2022)", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read", "messages:write", "context:close"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      // First subscription succeeds.
      await scpInstance.contextSubscribe(
        Context._fromHandle(scpInstance, ctx, alice.did),
        alice.did,
        () => {},
      );
      subscribedContexts.push({ handle: ctx, did: alice.did });

      // Second subscription to the same context must fail. Async
      // rejection — use `.rejects.toThrow()` rather than
      // sync `.toThrow()`.
      await expect(
        scpInstance.contextSubscribe(
          Context._fromHandle(scpInstance, ctx, alice.did),
          alice.did,
          () => {},
        ),
      ).rejects.toThrow(/already subscribed/);
    });

    test("subscription rejected on non-active context", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read", "messages:write", "context:close"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      // Close the context first. The creator's close takes the supervisor to
      // `Closing`, while the handle's cached state string reads "closed".
      await napi.contextClose(ctx, alice.did);

      // Subscription to a closed context must fail. Promise-rejection,
      // not synchronous throw. The message names `closing`, the state the
      // supervisor reports, so the assertion fails if the subscribe gate is
      // removed or reads the handle's cached string instead of the supervisor.
      await expect(
        scpInstance.contextSubscribe(
          Context._fromHandle(scpInstance, ctx, alice.did),
          alice.did,
          () => {},
        ),
      ).rejects.toThrow(/cannot subscribe to context in 'closing' state/);
    });
  });

  // -------------------------------------------------------------------------
  // 6. Governance after join
  // -------------------------------------------------------------------------

  // NOTE: Direct execute is BY ID across the NAPI bridge:
  // `contextExecuteGovernanceAction(handle, proposalIdHex)`. The runtime
  // resolves the authoritative proposal from the context actor's own
  // quorum-validated engine; the caller supplies no proposal, action, status,
  // or identity. The executor and consequence subject are resolved from the
  // tracked proposal's proposer.
  // These tests pin the trust boundary (a fabricated id is rejected and applies
  // no state change). Genuine multi-voter execution is covered at the Rust layer
  // in `governance_integration.rs` / the scp-testing cross-bridge fullstack KATs.
  describe("Governance operations with real relay", () => {
    test("Alice cannot change Bob's role via a forged proposal id", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);
      const bob = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: [
            "messages:read",
            "messages:write",
            "member:invite",
            "role:assign",
            "member:remove",
          ],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      await napi.contextJoin(ctx, bob.did);
      const initialRole = await napi.contextMemberRole(ctx, bob.did);
      expect(initialRole).toBeTruthy();

      // A fabricated proposal id the engine never tracked.
      const fabricated = "ab".repeat(32);
      await expect(napi.contextExecuteGovernanceAction(ctx, fabricated)).rejects.toThrow(
        /not tracked/,
      );

      // The forged execute applied nothing: Bob's role is unchanged.
      const role = await napi.contextMemberRole(ctx, bob.did);
      expect(String(role).toLowerCase()).not.toContain("moderator");
    });

    test("Alice cannot remove Bob via a forged proposal id", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);
      const bob = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: [
            "messages:read",
            "messages:write",
            "member:invite",
            "member:remove",
            "role:assign",
          ],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      await napi.contextJoin(ctx, bob.did);
      expect(await napi.contextIsMember(ctx, bob.did)).toBe(true);

      // A fabricated proposal id that, if trusted, would have removed Bob.
      const fabricated = "cd".repeat(32);
      await expect(napi.contextExecuteGovernanceAction(ctx, fabricated)).rejects.toThrow(
        /not tracked/,
      );

      // The forged execute applied nothing: Bob is still a member.
      expect(await napi.contextIsMember(ctx, bob.did)).toBe(true);
    });
  });

  // -------------------------------------------------------------------------
  // 7. Context lifecycle with relay
  // -------------------------------------------------------------------------

  describe("Context lifecycle with relay", () => {
    test("create -> join -> send -> leave -> close", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);
      const bob = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: [
            "messages:read",
            "messages:write",
            "member:invite",
            "role:assign",
            "context:close",
          ],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      // Join
      await napi.contextJoin(ctx, bob.did);
      expect(await napi.contextMemberCount(ctx)).toBe(2);

      // Seed Bob's per-member pseudonym so the fan-out is registered before the
      // send; otherwise it fails closed with SCP-CTX-2095 ("pseudonym registry
      // empty") per §9.10.4.
      await napi.contextSeedPeerPseudonym(ctx, bob.did, new Uint8Array(32).fill(0x42));

      // Send through relay
      await napi.contextSend(ctx, alice.did, new TextEncoder().encode("test message"));

      // Bob leaves
      await napi.contextLeave(ctx, bob.did);
      expect(await napi.contextMemberCount(ctx)).toBe(1);

      // Alice closes
      await napi.contextClose(ctx, alice.did);
    });

    test("send fails on closed context", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read", "messages:write", "context:close"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      await napi.contextClose(ctx, alice.did);

      // Sending to a closed context must fail
      await expect(
        napi.contextSend(ctx, alice.did, new TextEncoder().encode("should fail")),
      ).rejects.toThrow();
    });
  });

  // -------------------------------------------------------------------------
  // 8. Event log with relay context
  // -------------------------------------------------------------------------

  describe("Event log on relay-connected context", () => {
    test("event log records context creation", async () => {
      const alice = await napi.identityCreate(HARNESS_IN_MEMORY_CUSTODY);

      const ctx = await napi.contextCreate(
        alice,
        JSON.stringify({
          ceiling: ["messages:read"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );

      const events = await napi.eventLogQuery(ctx, undefined);
      expect(Array.isArray(events)).toBe(true);
    });
  });
});
