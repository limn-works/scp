/**
 * {@link InMemoryStorage} — an ephemeral, process-lifetime {@link JsStorage}.
 *
 * This is a LEGITIMATE production choice (ADR-057 T2), NOT a dev/test stand-in
 * masking a missing durable backend: the embedder KNOWINGLY selects ephemeral
 * storage (a throwaway tab, a stateless Worker, a "lose-device-lose-history"
 * session). Nothing is masked — persistence is honestly absent, and the client's
 * cold-presence restore simply finds an empty store on the next construction.
 * Durability, when wanted, is the explicit opt-in {@link IndexedDbStorage}.
 *
 * It is already synchronous, so it satisfies the driver's synchronous `Storage`
 * contract directly — no write-behind mirror is needed.
 */

import { sameRevision } from "./revision";
import type { JsStorage } from "./types";

export class InMemoryStorage implements JsStorage {
  readonly #map = new Map<string, Uint8Array>();
  readonly #revisions = new Map<string, Uint8Array>();
  /** Whether a holder holds this store; its data is this object alone. */
  #claimed = false;

  /** Returns the value under `key`, or `undefined` if absent. Never throws. */
  get(key: string): Uint8Array | undefined {
    return this.#map.get(key);
  }

  /**
   * Stores `value` under `key`. The wasm boundary already hands over an owned
   * `Uint8Array` copy detached from wasm memory, so it is retained directly.
   */
  set(key: string, value: Uint8Array, revision: Uint8Array): void {
    this.#map.set(key, value);
    this.#revisions.set(key, revision);
  }

  /**
   * Stores `value` under `key`, or deletes it where `value` is `undefined`, only
   * while the key's revision is `expected` (absent where `expected` is
   * `undefined`); returns whether it did.
   */
  putIf(
    key: string,
    expected: Uint8Array | undefined,
    value: Uint8Array | undefined,
    revision: Uint8Array | undefined,
  ): boolean {
    if (!sameRevision(expected, this.#revisions.get(key))) {
      return false;
    }
    if (value === undefined || revision === undefined) {
      this.delete(key);
    } else {
      this.set(key, value, revision);
    }
    return true;
  }

  /** Takes this store for one holder; `false` while another holds it. */
  claim(): boolean {
    if (this.#claimed) {
      return false;
    }
    this.#claimed = true;
    return true;
  }

  /** Gives back the hold {@link claim} took. */
  release(): void {
    this.#claimed = false;
  }

  /** Removes the value and the revision under `key`. Idempotent. */
  delete(key: string): void {
    this.#map.delete(key);
    this.#revisions.delete(key);
  }

  /** Every key starting with `prefix`, in insertion order. */
  listKeys(prefix: string): string[] {
    const out: string[] = [];
    for (const key of this.#map.keys()) {
      if (key.startsWith(prefix)) {
        out.push(key);
      }
    }
    return out;
  }
}
