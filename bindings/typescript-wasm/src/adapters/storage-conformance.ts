/**
 * {@link checkJsStorageConformance}: the check every {@link JsStorage} adapter
 * passes, the shipped ones and one an embedder writes
 * (`17-persistence-and-storage.md` §17.6, "Browser Clients Run Storage
 * In-Process").
 *
 * It opens two holders of one store and requires the adapter's two rules: one
 * holder at a time (a second holder's open is refused, or its claim answers
 * `false`, and a second claim of one object answers `false`), and a conditional
 * write that lands only over the revision it names, a delete included. It then
 * closes the first holder and requires the store to pass to the next one.
 */

import type { JsStorage } from "./types";

/** How the check reaches holders of one store. */
export interface JsStorageHolders {
  /**
   * Opens a holder of the store: a new instance over the same data where the
   * adapter has one per open (a tab, a worker), or the same object where the
   * object is the store. Rejects where the store refuses a second holder.
   */
  open(): Promise<JsStorage>;
  /** Ends a holder {@link open} returned, so another can take the store. */
  close(holder: JsStorage): Promise<void>;
}

/** The key the check writes; it deletes it before it returns. */
const KEY = "scp-conformance/put-if";

/** A 32-byte stand-in revision; the store compares revisions as opaque bytes. */
function revision(fill: number): Uint8Array {
  return new Uint8Array(32).fill(fill);
}

function require(condition: boolean, rule: string): void {
  if (!condition) {
    throw new Error(`JsStorage conformance: ${rule}`);
  }
}

/**
 * Resolves when the adapter `holders` reaches keeps both rules, and rejects
 * with the first rule it breaks.
 */
export async function checkJsStorageConformance(holders: JsStorageHolders): Promise<void> {
  const first = await holders.open();
  require(first.claim(), "a store nobody holds is taken by its first claim");
  require(!first.claim(), "a second claim of a held object answers false");

  let second: JsStorage | undefined;
  try {
    second = await holders.open();
  } catch {
    second = undefined; // the store refused the second holder's open
  }
  if (second !== undefined) {
    require(!second.claim(), "a second holder of a held store cannot claim it");
    if (second !== first) {
      await holders.close(second);
    }
  }

  const one = new Uint8Array([1]);
  const two = new Uint8Array([2]);
  require(first.putIf(KEY, undefined, one, revision(1)), "a write over an absent key lands");
  require(!first.putIf(
    KEY,
    undefined,
    two,
    revision(2),
  ), "a write naming absence over a value is refused");
  require(first.putIf(KEY, revision(1), two, revision(2)), "a write over the named revision lands");
  require(!first.putIf(
    KEY,
    revision(1),
    one,
    revision(1),
  ), "a write over an older revision is refused");
  require(first.get(KEY)?.[0] === 2, "a refused write changes nothing");
  require(!first.putIf(
    KEY,
    revision(1),
    undefined,
    undefined,
  ), "a delete over an older revision is refused");
  require(first.putIf(
    KEY,
    revision(2),
    undefined,
    undefined,
  ), "a delete over the named revision lands");
  require(first.get(KEY) === undefined, "a landed delete removes the value");

  first.release();
  await holders.close(first);
  const next = await holders.open();
  require(next.claim(), "a closed holder's store passes to the next holder");
  next.release();
  await holders.close(next);
}
