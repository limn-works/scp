/**
 * Process exit with SDK calls in flight and no completed `shutdown`
 * (persistence spec §17.6, Connections at Process Exit).
 *
 * The case runs 100 `bun` children. Each opens an `SCP` over SQLCipher
 * storage, creates one context, starts eight more `contextCreate` calls
 * without awaiting them, and calls `process.exit(0)` at once while they run.
 * bun frees every NAPI object when its environment tears down at exit,
 * whether or not a call still uses it, so each in-flight call runs on state it owns: every async export clones
 * what it reads on the JS thread before it spawns its future. The instance's
 * connection fence fences every connection before SQLCipher's and libcrypto's
 * exit teardown. So every child exits 0. A child that dies of a signal
 * reports a null exit code and the signal.
 *
 * CI runs this file on Linux, where it fails when an async export reads an
 * object the host freed: against an addon whose exports borrowed what they
 * read, 8 of 100 children died of `SIGILL`. Against the same addon, a case
 * that exited after 5 ms failed 1 of 100 children and a case that first gave
 * `shutdown` 1 ms failed none, so this file holds neither.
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

/** Each case: the child's milliseconds between starting its calls and exiting. */
const CASES: readonly {
  readonly name: string;
  readonly delayMillis: number;
}[] = [{ name: "exit at once", delayMillis: 0 }];

/** How one child ended. */
interface ChildResult {
  readonly exitCode: number | null;
  readonly signal: number | string | null;
  readonly stderr: string;
}

/** The child: `argv[2]` is its storage directory, `argv[3]` its delay. */
function childScript(): string {
  const src = JSON.stringify(join(HERE, "..", "src", "scp.ts"));
  const types = JSON.stringify(join(HERE, "..", "src", "types.ts"));
  const harness = JSON.stringify(join(HERE, "harness-custody.ts"));
  return `
import { SCP } from ${src};
import type { ContextParams } from ${types};
import { createInMemoryIdentity } from ${harness};

const [path, delay] = [process.argv[2], Number(process.argv[3])];
const scp = new SCP({ storage: { type: "sqlite", path, key: new Uint8Array(32).fill(0x44) } });
const creator = await createInMemoryIdentity(scp);
const params: ContextParams = {
  ceiling: ["messages:read", "messages:write"],
  memoryScope: "full",
  governance: { model: "single_admin" },
  epochRetention: 8,
  outletRegistrationPolicy: { rules: [] },
};
await scp.contextCreate(creator, params);
for (let i = 0; i < 8; i++) {
  scp.contextCreate(creator, params).catch(() => {});
}
await Bun.sleep(delay);
process.exit(0);
`;
}

/** Runs one child over a fresh directory under `parent`. */
async function runChild(script: string, parent: string, delayMillis: number): Promise<ChildResult> {
  const dir = await mkdtemp(join(parent, "child-"));
  const child = Bun.spawn([process.execPath, "run", script, dir, String(delayMillis)], {
    stdout: "ignore",
    stderr: "pipe",
  });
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
  for (const { name, delayMillis } of CASES) {
    it(`exits cleanly in every run: ${name}`, async () => {
      const parent = await mkdtemp(join(tmpdir(), "scp-exit-"));
      try {
        const script = join(parent, "child.ts");
        await writeFile(script, childScript());
        const results: ChildResult[] = [];
        for (let first = 0; first < RUNS; first += PARALLEL) {
          const batch: Promise<ChildResult>[] = [];
          for (let i = first; i < Math.min(first + PARALLEL, RUNS); i++) {
            batch.push(runChild(script, parent, delayMillis));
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
