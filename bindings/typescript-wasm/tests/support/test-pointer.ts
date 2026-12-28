/**
 * A browser client under a test release pointer, for the tests that need a
 * node socket to open (`09-security-model.md` §9.6.3, "The fetch").
 *
 * The suite's own builds carry no pointer, so no node socket opens through
 * the production glue. The `testing` build exports
 * `WasmScpClient.fromJsUnderTestPointer`, which builds the client under a
 * pointer whose one bootstrap node is {@link TEST_NODE}, through
 * `ScpClient::with_node_list_pointer`, the testing path the Rust tests use.
 * That export exists only in the test build, so it is reached through the
 * test build's own glue, initialized here with the same stamped bytes
 * {@link loadRealWasm} loads, and the client it builds is wrapped in the
 * real {@link ScpBrowserClient}.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireCurrentTestWasm, testWasmPath } from "../../scripts/test-wasm-stamp";
import {
  buildArgs,
  OUT_NAME,
  repoRootFromPackageRoot,
  TEST_OUT_DIR,
} from "../../scripts/wasm-build";
import {
  InMemoryStorage,
  type JsNodeSocketPort,
  ScpBrowserClient,
  type WebSocketNodeSocketPort,
} from "../../src/index";
import { stubCustody } from "./stubs";

/** The test pointer's one bootstrap node. */
export const TEST_NODE = "wss://n.example.com/scp/v1";

/** The test build's glue, as far as these tests call it. */
interface TestGlue {
  default(input: { module_or_path: Uint8Array }): Promise<unknown>;
  WasmScpClient: {
    fromJsUnderTestPointer(
      custody: unknown,
      storage: unknown,
      socket: unknown,
      nodeSockets: JsNodeSocketPort,
      bootstrap: string,
      genesisHash: Uint8Array,
    ): unknown;
  };
}

/** The private constructor of {@link ScpBrowserClient}, which these tests call. */
type Wrap = new (
  inner: unknown,
  managedSocket?: undefined,
  managedNodeSockets?: WebSocketNodeSocketPort,
) => ScpBrowserClient;

const packageRoot = fileURLToPath(new URL("../../", import.meta.url));
const repoRoot = repoRootFromPackageRoot(packageRoot);
const outDir = join(packageRoot, TEST_OUT_DIR);

let gluePromise: Promise<TestGlue> | undefined;

/** The test build's glue, initialized once per test process. */
export function testGlue(): Promise<TestGlue> {
  if (!gluePromise) {
    gluePromise = (async () => {
      requireCurrentTestWasm(outDir, repoRoot, buildArgs({ test: true, repoRoot, packageRoot }));
      const glue = (await import(join(outDir, `${OUT_NAME}.js`))) as TestGlue;
      await glue.default({ module_or_path: new Uint8Array(readFileSync(testWasmPath(outDir))) });
      return glue;
    })();
  }
  return gluePromise;
}

/**
 * A client of DID `did` under the test pointer whose node sockets are
 * `nodeSockets`; `managed` is the port the client closes on `close()` as a
 * {@link ScpBrowserClient.connect} client closes its own. Its launch cadence
 * opens a socket to {@link TEST_NODE} on the task queue.
 */
export async function clientUnderTestPointer(
  did: string,
  nodeSockets: JsNodeSocketPort,
  managed?: WebSocketNodeSocketPort,
): Promise<ScpBrowserClient> {
  const glue = await testGlue();
  const inner = glue.WasmScpClient.fromJsUnderTestPointer(
    stubCustody(did),
    new InMemoryStorage(),
    { send: () => {} },
    nodeSockets,
    TEST_NODE,
    new Uint8Array(32).fill(7),
  );
  return new (ScpBrowserClient as unknown as Wrap)(inner, undefined, managed);
}

/** Waits on the task queue until `done()` holds, or fails after 200 turns. */
export async function until(done: () => boolean): Promise<void> {
  for (let turn = 0; turn < 200 && !done(); turn += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  if (!done()) {
    throw new Error("the condition never held");
  }
}
