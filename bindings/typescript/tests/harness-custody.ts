/**
 * Test-harness custody: the one place a test reaches the in-memory key store.
 *
 * Spec `03-identity.md` §3.2.2 says an SDK's custody type carries
 * `encrypted_file` and `os_keystore` and no other member, and that `in_memory`
 * is a testing-build affordance a test harness reaches outside the SDK's
 * custody type. {@link CustodyType} therefore has no `"in_memory"` member, and
 * every test that needs in-memory custody sends the raw string to the native
 * addon through this module.
 *
 * {@link KeyEventHarnessCustody} signs key events through the addon's
 * `testing`-only key-event export, with each seed held in Rust memory
 * (PQ-013).
 *
 * Only an addon built with the bridge's `testing` feature accepts the string;
 * a shipped addon answers it with `SCP-IDENT-1008` and builds nothing. This
 * file lives under `tests/`, which `src/index.ts` never imports and the
 * package's `files` list (`dist/`) never ships.
 */

import { mapBridgeError } from "../src/errors";
import { Identity } from "../src/identity";
import { loadNativeAddon } from "../src/internal/native";
import { __getNativeScp, type SCP } from "../src/scp";

/**
 * The raw custody string a `testing` addon maps to its in-memory key store.
 * Tests that drive the internal bridge (`createNativeBridge`), whose
 * `identityCreate` takes a plain string, pass this constant.
 */
export const HARNESS_IN_MEMORY_CUSTODY = "in_memory";

/** The addon methods these helpers call, typed to take a raw custody string. */
interface RawIdentityCreate {
  identityCreate(custody: string): Promise<unknown>;
}

function rawAddon(scp: SCP): RawIdentityCreate {
  return __getNativeScp(scp) as unknown as RawIdentityCreate;
}

/**
 * Creates an identity whose keys live in the testing addon's in-memory key
 * store, wrapped and error-mapped the way {@link SCP.identityCreate} wraps it.
 */
export async function createInMemoryIdentity(scp: SCP): Promise<Identity> {
  try {
    return Identity._fromHandle(scp, await rawAddon(scp).identityCreate(HARNESS_IN_MEMORY_CUSTODY));
  } catch (err) {
    throw mapBridgeError(err);
  }
}

/** A `TestingKeyEventSeed` the addon returns: its seed stays in Rust memory. */
interface NativeKeyEventSeed {
  readonly publicKey: number[];
  readonly kind: string;
}

/** The addon's `testing`-only key-event exports. */
interface KeyEventExports {
  testingKeyEventSeedGenerate(kind: string): NativeKeyEventSeed;
  testingSignKeyEvent(seed: NativeKeyEventSeed, preimage: number[], context: string): number[];
}

function keyEventExports(): KeyEventExports {
  const addon = loadNativeAddon();
  if (
    typeof addon.testingKeyEventSeedGenerate !== "function" ||
    typeof addon.testingSignKeyEvent !== "function"
  ) {
    throw new Error("native addon has no key-event testing exports: build it with `testing`");
  }
  return addon as unknown as KeyEventExports;
}

/**
 * Test-harness custody of key-event keys whose seeds stay in Rust memory.
 *
 * A production host-callback custody holds no key-event key (spec
 * `17-persistence-and-storage.md` §17.8), so a harness that signs a key event
 * goes through the addon's `testing`-only export (PQ-013): each key is a
 * native `TestingKeyEventSeed`, which keeps its seed in Rust memory and wipes
 * it on drop, and {@link signKeyEvent} signs through `testingSignKeyEvent`.
 * JavaScript never sees a seed byte. An addon built without `testing` has
 * neither export, so a test that uses this class fails on a shipped build.
 */
export class KeyEventHarnessCustody {
  readonly #seeds = new Map<string, NativeKeyEventSeed>();

  /**
   * Mints a `"composite"` or `"recovery"` key-event key and returns its id.
   *
   * @throws {CryptoError} `SCP-CRYPTO-4060` for any other kind.
   */
  generate(kind: string): string {
    const exports = keyEventExports();
    let seed: NativeKeyEventSeed;
    try {
      seed = exports.testingKeyEventSeedGenerate(kind);
    } catch (err) {
      throw mapBridgeError(err);
    }
    const keyId = String(this.#seeds.size + 1);
    this.#seeds.set(keyId, seed);
    return keyId;
  }

  /** `"composite"` or `"recovery"`. */
  kind(keyId: string): string {
    return this.#seed(keyId).kind;
  }

  /** 2,689 bytes for a composite key, 48 for a recovery key. */
  publicKey(keyId: string): Uint8Array {
    return Uint8Array.from(this.#seed(keyId).publicKey);
  }

  /**
   * Signs a whole §9.5.1 key-event `preimage` under the §9.5 `context`: the
   * 4,732-byte signature field for a composite key, the 16,224-byte SLH-DSA
   * signature for a recovery key.
   *
   * @throws {CryptoError} `SCP-CRYPTO-4060` for an unregistered context, the
   *   recovery context on a composite key, or any other context on a recovery
   *   key.
   */
  signKeyEvent(keyId: string, preimage: Uint8Array, context: string): Uint8Array {
    const seed = this.#seed(keyId);
    try {
      return Uint8Array.from(
        keyEventExports().testingSignKeyEvent(seed, Array.from(preimage), context),
      );
    } catch (err) {
      throw mapBridgeError(err);
    }
  }

  #seed(keyId: string): NativeKeyEventSeed {
    const seed = this.#seeds.get(keyId);
    if (seed === undefined) throw new Error(`no key-event key ${keyId}`);
    return seed;
  }
}
