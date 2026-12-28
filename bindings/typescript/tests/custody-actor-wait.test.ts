/**
 * Spec 09 §9.16.1 with a JavaScript callback custody: Alice's identity
 * wrapping key lives in a host keychain, so the actor turn that opens Bob's
 * sender-key `KeyResponse` awaits the host's `decapsulate` through the custody's
 * ThreadsafeFunction. While that callback runs on the JS thread, it asks the
 * same actor for its member count with `contextMemberCount`. The query is
 * queued behind the turn that is waiting on the callback, so it can settle
 * only if the bridge awaits the actor without holding the JS thread: the
 * callback returns, the `KeyResponse` installs Bob's sender key, and then the
 * count resolves.
 *
 * A bridge call that blocked the JS thread on the actor's reply (a sync getter
 * over `block_on`) would deadlock here: the turn waits on a callback the
 * blocked thread can never run, and the call waits on the turn.
 *
 * Bob runs on a second instance whose context sends are captured, and Alice
 * receives them through the actor's relay receive path
 * (`testingDeliverIncoming`), so the test holds the exact bytes without a
 * relay. Requires the addon built with `testing`; skips otherwise.
 */

import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { KeyNotFoundError } from "../src/errors";
import { toNativeCustodyProvider } from "../src/internal/custody-adapter";
import { loadNativeAddon } from "../src/internal/native";
import {
  type CustodyKeyRole,
  type CustodyKeyType,
  type CustodyPublicKey,
  type KeyCustodyProvider,
  p256SoftwarePseudonymPoint,
} from "../src/scp";
import { MlKemKeys } from "./host-seed-keys";
import { napiSuite } from "./napi-guard";

const suite = await napiSuite(() => {
  // biome-ignore lint/suspicious/noExplicitAny: the native addon is untyped
  const addon: any = loadNativeAddon();
  const probe = new addon.SCP(JSON.stringify({ type: "in_memory" }));
  if (typeof probe.testingDeliverIncoming !== "function") {
    throw new Error(
      "native addon has no testingDeliverIncoming: build it with the `testing` feature",
    );
  }
  return addon;
});

/** Ed25519 PKCS8 DER prefix; the 32-byte seed follows. */
const ED25519_PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");

/**
 * Ed25519 identity seeds and MLKEM1024-P384 wrapping keys held as seeds the
 * SDK helpers run (spec §17.8). Only an `hpke-mlkem1024-p384` key
 * decapsulates: the join opens the sealed invitation through the wrapping
 * key (spec 09 §9.16.2), so a decapsulation under an Ed25519 key fails the
 * test. `onWrappingDecapsulate`, when set, runs once inside the next
 * `hpke-mlkem1024-p384` decapsulation, before the host answers.
 */
class WrappingDecapsulateKeychain implements KeyCustodyProvider {
  #seeds = new Map<string, Uint8Array>();
  #kem = new MlKemKeys();
  #roles = new Map<string, CustodyKeyRole>();
  #next = 1;
  onWrappingDecapsulate: (() => void) | undefined;

  generateKeypair(keyType: CustodyKeyType, role: CustodyKeyRole): string {
    if (keyType !== "ed25519" && keyType !== "hpke-mlkem1024-p384") {
      throw new Error(`this keychain holds ed25519 and hpke-mlkem1024-p384 keys, not ${keyType}`);
    }
    const kid = String(this.#next++);
    this.#roles.set(kid, role);
    if (keyType === "hpke-mlkem1024-p384") this.#kem.generate(kid);
    else this.#seeds.set(kid, new Uint8Array(crypto.randomBytes(32)));
    return kid;
  }

  #seed(keyId: string): Uint8Array {
    const seed = this.#seeds.get(keyId);
    if (seed === undefined) throw new KeyNotFoundError(`unknown key id: ${keyId}`);
    return seed;
  }

  #role(keyId: string): CustodyKeyRole {
    const role = this.#roles.get(keyId);
    if (role === undefined) throw new KeyNotFoundError(`unknown key id: ${keyId}`);
    return role;
  }

  #edKey(keyId: string): crypto.KeyObject {
    const der = Buffer.concat([ED25519_PKCS8, Buffer.from(this.#seed(keyId))]);
    return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  }

  sign(keyId: string, message: Uint8Array): Uint8Array {
    return new Uint8Array(crypto.sign(null, Buffer.from(message), this.#edKey(keyId)));
  }

  signComposite(keyId: string): Uint8Array {
    throw new Error(`signComposite on a key this host never mints: ${keyId}`);
  }

  getPublicKey(keyId: string): CustodyPublicKey {
    if (this.#kem.has(keyId)) {
      return {
        keyType: "hpke-mlkem1024-p384",
        publicKey: this.#kem.publicKey(keyId),
        role: this.#role(keyId),
      };
    }
    const jwk = crypto.createPublicKey(this.#edKey(keyId)).export({ format: "jwk" }) as {
      x: string;
    };
    return {
      keyType: "ed25519",
      publicKey: new Uint8Array(Buffer.from(jwk.x, "base64url")),
      role: this.#role(keyId),
    };
  }

  destroyKey(keyId: string): void {
    this.#seeds.delete(keyId);
    this.#kem.delete(keyId);
    this.#roles.delete(keyId);
  }

  decapsulate(keyId: string, enc: Uint8Array): Uint8Array {
    if (this.#kem.has(keyId)) {
      const hook = this.onWrappingDecapsulate;
      this.onWrappingDecapsulate = undefined;
      hook?.();
      return this.#kem.decapsulate(keyId, enc);
    }
    throw new Error(`decapsulate on a non-wrapping key: ${keyId}`);
  }

  derivePseudonym(keyId: string, contextId: Uint8Array): Uint8Array {
    return p256SoftwarePseudonymPoint(this.#seed(keyId), contextId);
  }

  deriveRotatablePseudonym(keyId: string, contextId: Uint8Array, epoch: bigint): Uint8Array {
    return p256SoftwarePseudonymPoint(this.#seed(keyId), contextId, epoch);
  }

  custodyType(_keyId: string): string {
    return "software";
  }
}

/** One payload's result from `testingDeliverIncoming`. */
interface DeliveryResult {
  outcome?: string;
  plaintext?: Buffer;
  error?: string;
}

/** Resolves with `promise`, or rejects once `ms` pass. */
function within<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} did not settle within ${ms} ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

const CEILING = [
  "messages:read",
  "messages:write",
  "role:assign",
  "member:invite",
  "governance:propose",
  "governance:vote",
];

suite.describe("callback custody under a concurrent actor wait", (addon) => {
  describe("callback custody under a concurrent actor wait", () => {
    test("a KeyResponse turn awaiting the host's decapsulate completes while JS awaits contextMemberCount on the same actor", async () => {
      // Callback custody refuses storage that does not persist (spec §17.3).
      const aliceDir = await mkdtemp(join(tmpdir(), "scp-actor-wait-"));
      const alice = new addon.SCP(
        JSON.stringify({ type: "sqlite", path: aliceDir, key: "5c".repeat(32) }),
      );
      const bob = new addon.SCP(JSON.stringify({ type: "in_memory" }));
      try {
        const host = new WrappingDecapsulateKeychain();
        const aliceId = await alice.identityCreateWithCustody(toNativeCustodyProvider(host));
        const bobId = await bob.identityCreate("in_memory");
        const sent = bob.testingCaptureContextSends(bobId.did);

        // Bob creates X and adds Alice; her join opens the Welcome through her host.
        const params = {
          ceiling: CEILING,
          mode: "Encrypted",
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
        };
        const bobCtx = await bob.contextCreate(bobId, JSON.stringify(params));
        // What Bob published before Alice's epoch never reaches her.
        sent.take();
        const reservation = await alice.reserveKeyPackage(aliceId.did);
        const invite = await bob.inviteMember(
          bobCtx.contextId,
          bobId.did,
          aliceId.did,
          Array.from(reservation.keyPackagePublic as Uint8Array),
          [],
        );
        const aliceCtx = await alice.contextJoinFromWelcome(
          aliceId.did,
          invite.bundle,
          reservation.reservationId,
        );
        // No relay carries Alice's routing announcement in this test.
        await bob.contextSeedPeerPseudonym(bobCtx, aliceId.did, Buffer.alloc(32, 0x41));
        await bob.contextSend(bobCtx, bobId.did, Array.from(Buffer.from("hello alice")), null);
        // The add's Commit, Bob's KeyResponse sealed to Alice's wrapping key, his message.
        const published: Buffer[] = sent.take();
        expect(published.length).toBe(3);
        await addon.testingAdmitJoinedMember(alice, bob, aliceCtx.contextId, aliceId.did);

        // Inside the KeyResponse turn's decapsulate, ask the same actor for its count.
        let count: Promise<number> | undefined;
        host.onWrappingDecapsulate = () => {
          count = alice.contextMemberCount(aliceCtx);
        };
        const results = await within<DeliveryResult[]>(
          alice.testingDeliverIncoming(aliceCtx.contextId, published),
          10_000,
          "delivery",
        );
        expect(count).toBeDefined();
        expect(await within(count as Promise<number>, 10_000, "contextMemberCount")).toBe(2);

        expect(results.length).toBe(3);
        const [commit, keyResponse, message] = results as [
          DeliveryResult,
          DeliveryResult,
          DeliveryResult,
        ];
        // The add's Commit moves the group into the epoch Alice joined at
        // through her Welcome, so her group, already in that epoch, refuses
        // the Commit framed under the epoch before it; she needs it from no path.
        expect(commit.error).toContain("Message epoch differs from the group's epoch");
        expect(keyResponse).toMatchObject({ outcome: "handled" });
        // Bob's message opens only under his sender key, so it opening without
        // an error shows the KeyResponse installed that key. Alice never saw
        // the message Bob sent when he created X (sequence 1), so this one
        // (sequence 2) may be held in her reorder buffer ("handled") rather
        // than surfaced ("application"); runs have produced both.
        expect(message.error ?? null).toBeNull();
        expect(["handled", "application"]).toContain(message.outcome ?? "");
        // A surfaced message is Bob's. Expect "application" alone once the
        // issue "A joiner holds the first post-join message from each
        // existing sender as a false sequence gap" is fixed.
        if (message.outcome === "application") {
          expect(Buffer.from(message.plaintext ?? []).toString()).toBe("hello alice");
        }
      } finally {
        await alice.shutdown(1000n).catch(() => {});
        await bob.shutdown(1000n).catch(() => {});
        await rm(aliceDir, { recursive: true, force: true });
      }
    }, 30_000);
  });
});
