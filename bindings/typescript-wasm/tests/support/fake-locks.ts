/**
 * A Web Locks `LockManager` for tests: one instance is one origin, which every
 * tab, worker and page of that origin shares, as `navigator.locks` is. It keeps
 * the parts `IndexedDbStorage` relies on: an exclusive lock is granted to one
 * request at a time, `ifAvailable` answers `null` while the lock is held, even
 * to the holder's own context, the lock is held until the callback's promise
 * settles, and a stolen lock rejects its holder's request.
 */

interface Held {
  readonly steal: (reason: unknown) => void;
}

export class FakeLocks {
  readonly #held = new Map<string, Held>();

  request(
    name: string,
    options: LockOptions,
    callback: (lock: Lock | null) => unknown,
  ): Promise<unknown> {
    if (this.#held.has(name)) {
      if (options.ifAvailable === true) {
        return Promise.resolve().then(() => callback(null));
      }
      return Promise.reject(new Error("FakeLocks queues no request; ask with ifAvailable"));
    }
    return new Promise((resolve, reject) => {
      // A stolen hold ends at once; this request's later settling then leaves
      // whatever hold came after it alone.
      const entry: Held = {
        steal: (reason) => {
          this.#held.delete(name);
          reject(reason);
        },
      };
      const end = (): boolean => {
        if (this.#held.get(name) !== entry) {
          return false;
        }
        this.#held.delete(name);
        return true;
      };
      this.#held.set(name, entry);
      Promise.resolve()
        .then(() => callback({ name, mode: "exclusive" } as Lock))
        .then(
          (value) => {
            if (end()) {
              resolve(value);
            }
          },
          (reason: unknown) => {
            if (end()) {
              reject(reason);
            }
          },
        );
    });
  }

  /** Whether some context holds the lock `name`. */
  holds(name: string): boolean {
    return this.#held.has(name);
  }

  /** Takes the lock `name` from its holder, as `steal: true` does. */
  steal(name: string): void {
    this.#held.get(name)?.steal(new DOMException("the lock was stolen", "AbortError"));
  }

  /** This fake as the `LockManager` an adapter takes. */
  get manager(): LockManager {
    return this as unknown as LockManager;
  }
}
