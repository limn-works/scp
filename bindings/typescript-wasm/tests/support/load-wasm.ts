/**
 * Loads the REAL, built wasm into the SDK under bun for the test suite.
 *
 * The suite exercises `ScpBrowserClient` against the actual compiled
 * `scp-client-wasm` surface — never a hand-written mock of `WasmScpClient` (a
 * drifting mock is exactly the "test stand-in masks reality" failure that hid the
 * transport blockers). The `--features testing` build enables the offline
 * did:key/did:test fixtures the two-party exchange uses; the shipped production
 * build never enables it.
 *
 * The façade's glue is the production glue (`src/wasm`); feeding it the test
 * build's wasm BYTES exercises the identical method bodies with the testing
 * feature's DID parsing — the JS import ABI is unchanged by the feature (it only
 * flips Rust-internal DID-format acceptance).
 *
 * This loader never builds the wasm. A build run from a test hook runs under
 * the hook's time limit: bun kills the child when the limit expires, so the
 * suite's verdict would depend on how long cargo and wasm-opt take on the
 * machine. `bun run build:wasm:test` builds the test wasm before `bun test`
 * starts: CI runs it in a step of its own, and `bun run test` runs it first.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { initScp } from "../../src/index";

const packageRoot = fileURLToPath(new URL("../../", import.meta.url));
const testWasmPath = join(packageRoot, "tests", ".wasm-test", "scp_client_wasm_bg.wasm");

/** Throws an error naming the build command when the test wasm has not been built. */
function requireTestWasm(): void {
  if (!existsSync(testWasmPath)) {
    throw new Error(
      `the test wasm ${testWasmPath} does not exist — build it before the suite with \`bun run build:wasm:test\` in bindings/typescript-wasm (\`bun run test\` builds it and then runs \`bun test\`).`,
    );
  }
}

let initPromise: Promise<void> | undefined;

/** Initializes the SDK with the real test wasm exactly once for the suite. */
export function loadRealWasm(): Promise<void> {
  if (!initPromise) {
    requireTestWasm();
    const bytes = readFileSync(testWasmPath);
    // A fresh Uint8Array over the file bytes; the wasm-bindgen `init` accepts a
    // BufferSource and instantiates it against the (production) glue's imports.
    initPromise = initScp(new Uint8Array(bytes));
  }
  return initPromise;
}
