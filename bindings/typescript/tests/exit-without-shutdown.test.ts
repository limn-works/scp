/**
 * Process exit with SDK calls in flight and no completed `shutdown`
 * (persistence spec §17.6, Connections at Process Exit).
 *
 * Each case runs a `bun` child that opens an `SCP` over SQLCipher storage,
 * creates one context, starts eight more `contextCreate` calls without
 * awaiting them, and calls `process.exit(0)` while they run: after 0 ms,
 * after 5 ms, or after a `shutdown` given 1 ms. bun frees every NAPI object
 * when its environment tears down at exit, whether or not a call still uses
 * it, so each in-flight call runs on state it owns: every async export clones
 * what it reads on the JS thread before it spawns its future. The instance's
 * connection fence fences every connection before SQLCipher's and libcrypto's
 * exit teardown. So every child exits 0. A child that dies of a signal
 * reports a null exit code and the signal.
 *
 * Requires the NAPI addon built with the bridge's `testing` feature, for the
 * in-memory identity.
 */

import { expect, it } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SCP } from "../src/scp";
import { napiSuite } from "./napi-guard";

/** This test file's directory. */
const HERE = import.meta.dir;

/** Child processes per case. */
const RUNS = 100;

/** Child processes that run at once. */
const PARALLEL = 8;

/** Each case: the child's milliseconds between starting its calls and exiting, and whether it shuts down first. */
const CASES: readonly {
  readonly name: string;
  readonly delayMillis: number;
  readonly shutdown: boolean;
}[] = [
  { name: "exit at once", delayMillis: 0, shutdown: false },
  { name: "exit after 5 ms", delayMillis: 5, shutdown: false },
  { name: "exit after a 1 ms shutdown", delayMillis: 0, shutdown: true },
];

/** How one child ended. */
interface ChildResult {
  readonly exitCode: number | null;
  readonly signal: number | string | null;
  readonly stderr: string;
}

/** The child: `argv[2]` is its storage directory, `argv[3]` its delay, `argv[4]` "shutdown" or "drop". */
function childScript(): string {
  const src = JSON.stringify(join(HERE, "..", "src", "scp.ts"));
  const harness = JSON.stringify(join(HERE, "harness-custody.ts"));
  return `
import { SCP } from ${src};
import { createInMemoryIdentity } from ${harness};

const [path, delay, kase] = [process.argv[2], Number(process.argv[3]), process.argv[4]];
const scp = new SCP({ storage: { type: "sqlite", path, key: new Uint8Array(32).fill(0x44) } });
const creator = await createInMemoryIdentity(scp);
const params = JSON.stringify({
  ceiling: ["messages:read", "messages:write"],
  memoryScope: "full",
  governance: "single_admin",
});
await scp.contextCreate(creator, params);
for (let i = 0; i < 8; i++) {
  scp.contextCreate(creator, params).catch(() => {});
}
await Bun.sleep(delay);
if (kase === "shutdown") {
  await scp.shutdown(0.001).catch(() => {});
}
process.exit(0);
`;
}

/** Runs one child over a fresh directory under `parent`. */
async function runChild(
  script: string,
  parent: string,
  delayMillis: number,
  shutdown: boolean,
): Promise<ChildResult> {
  const dir = await mkdtemp(join(parent, "child-"));
  const child = Bun.spawn(
    [process.execPath, "run", script, dir, String(delayMillis), shutdown ? "shutdown" : "drop"],
    { stdout: "ignore", stderr: "pipe" },
  );
  const [stderr] = await Promise.all([new Response(child.stderr).text(), child.exited]);
  return { exitCode: child.exitCode, signal: child.signalCode, stderr };
}

// The suite skips only when no NAPI addon is installed for this platform
// (`napiSuite`); every other probe failure fails the file.
const suite = await napiSuite(() => {
  const probe = new SCP({ storage: { type: "in_memory" } });
  probe.shutdown(1).catch(() => {});
});

suite.describe("process exit with SDK calls in flight", () => {
  for (const { name, delayMillis, shutdown } of CASES) {
    it(`exits cleanly in every run: ${name}`, async () => {
      const parent = await mkdtemp(join(tmpdir(), "scp-exit-"));
      try {
        const script = join(parent, "child.ts");
        await writeFile(script, childScript());
        const results: ChildResult[] = [];
        for (let first = 0; first < RUNS; first += PARALLEL) {
          const batch: Promise<ChildResult>[] = [];
          for (let i = first; i < Math.min(first + PARALLEL, RUNS); i++) {
            batch.push(runChild(script, parent, delayMillis, shutdown));
          }
          results.push(...(await Promise.all(batch)));
        }
        const failed = results.filter((r) => r.exitCode !== 0);
        expect(
          failed.length,
          `${failed.length} of ${RUNS} children (${name}) failed; the first: ${JSON.stringify(failed[0])}`,
        ).toBe(0);
      } finally {
        await rm(parent, { recursive: true, force: true });
      }
    }, 600_000);
  }
});
