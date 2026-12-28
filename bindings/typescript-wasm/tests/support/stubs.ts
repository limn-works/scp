/**
 * Test doubles for the EXTERNAL ports (never for the client under test).
 *
 * The custody double implements the {@link JsKeyCustody} contract but only its
 * one wired method, `did()`, is exercised by the driver in this slice — exactly
 * the surface a real embedder custody exposes today (the sign/dhAgree seams are
 * unwired SEAMs). Storage/socket use the real production adapters.
 */

import type { JsKeyCustody, JsNodeSocketPort } from "../../src/index";

/**
 * A custody double whose `did()` returns the given DID (the only method with a
 * driver call site this slice). The seam methods throw — they must never be
 * reached on a driver path.
 */
export function stubCustody(did: string): JsKeyCustody {
  const seam = (): never => {
    throw new Error("custody SEAM reached — it has no driver call site in this slice");
  };
  return {
    did: () => did,
    sign: seam,
    getPublicKey: seam,
    generateKeypair: seam,
    destroyKey: async () => {},
    dhAgree: seam,
    decapsulate: seam,
  };
}

/**
 * A node-socket port for tests that never read the node list: it opens no
 * socket, so a refresh over it reads no node.
 */
export function stubNodeSockets(): JsNodeSocketPort {
  return {
    open: () => {
      throw new Error("this test opens no node socket");
    },
    close: () => {},
  };
}
