/**
 * The comparison a conditional write (`JsStorage.putIf`) runs: whether the
 * revision a writer names equals the revision kept beside the key's value,
 * where `undefined` on either side means the key is absent
 * (`17-persistence-and-storage.md` §17.6, "Browser Clients Run Storage
 * In-Process").
 */

/** Whether two revisions are both absent, or both present with equal bytes. */
export function sameRevision(a: Uint8Array | undefined, b: Uint8Array | undefined): boolean {
  if (a === undefined || b === undefined) {
    return a === b;
  }
  if (a.length !== b.length) {
    return false;
  }
  return a.every((byte, i) => byte === b[i]);
}
