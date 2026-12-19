/**
 * Process exit without a completed `shutdown` (persistence spec §17.6,
 * Connections at Process Exit).
 *
 * Each case runs a `bun` child that opens an `SCP` over SQLCipher storage,
 * creates two contexts, calls `contextRestoreAll`, and ends with the instance
 * open: once
 * without calling `shutdown`, once after a `shutdown` given 1 ms. The
 * instance's connection pool fences every connection before SQLCipher's and
 * libcrypto's exit teardown, so every child exits 0. A child that dies of a
 * signal reports a null exit code and the signal.
 *
 * Every SDK call is awaited before the child ends. An SDK call still in
 * flight at exit borrows its `Scp` object across an await, and bun frees that
 * object at environment teardown, so the call reads freed memory whether or
 * not SQLCipher is fenced. The Rust-level tests in
 * `crates/scp-ffi/napi/src/context.rs` cover actors writing at exit.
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

/** Child processes per case. */
const RUNS = 100;

/** Child processes that run at once. */
const PARALLEL = 8;

/** The child: `argv[2]` is its storage directory, `argv[3]` the case. */
function childScript(): string {
  const src = JSON.stringify(join(import.meta.dir, "..", "src", "scp.ts"));
  const harness = JSON.stringify(join(import.meta.dir, "harness-custody.ts"));
  return `
import { SCP } from ${src};
import { createInMemoryIdentity } from ${harness};

const [path, kase] = [process.argv[2], process.argv[3]];
const scp = new SCP({ storage: { type: "sqlite", path, key: new Uint8Array(32).fill(0x44) } });
const creator = await createInMemoryIdentity(scp);
const params = JSON.stringify({
  ceiling: ["messages:read", "messages:write"],
  memoryScope: "full",
  governance: "single_admin",
});
for (let i = 0; i < 2; i++) {
  await scp.contextCreate(creator, params);
}
await scp.contextRestoreAll();
if (kase === "shutdown") {
  await scp.shutdown(0.001).catch(() => {});
}
`;
}

/** Runs one child over a fresh directory under `parent`. */
async function runChild(
  script: string,
  parent: string,
  kase: string,
): Promise<{ exitCode: number | null; signal: number | string | null; stderr: string }> {
  const dir = await mkdtemp(join(parent, "child-"));
  const child = Bun.spawn([process.execPath, "run", script, dir, kase], {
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

suite.describe("process exit without a completed shutdown", () => {
  for (const kase of ["drop", "shutdown"]) {
    it(`exits cleanly in every run of case ${kase}`, async () => {
      const parent = await mkdtemp(join(tmpdir(), "scp-exit-"));
      try {
        const script = join(parent, "child.ts");
        await writeFile(script, childScript());
        const results = [];
        for (let first = 0; first < RUNS; first += PARALLEL) {
          const batch = [];
          for (let i = first; i < Math.min(first + PARALLEL, RUNS); i++) {
            batch.push(runChild(script, parent, kase));
          }
          results.push(...(await Promise.all(batch)));
        }
        const failed = results.filter((r) => r.exitCode !== 0);
        expect(
          failed.length,
          `${failed.length} of ${RUNS} children of case ${kase} failed; the first: ` +
            `${JSON.stringify(failed[0])}`,
        ).toBe(0);
      } finally {
        await rm(parent, { recursive: true, force: true });
      }
    }, 600_000);
  }
});
