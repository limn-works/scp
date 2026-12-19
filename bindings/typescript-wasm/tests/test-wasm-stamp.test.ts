/**
 * The test-wasm stamp check, over a temporary repository and output directory. No test
 * here builds wasm: each writes a stand-in wasm file and the stamp the build would write.
 */

import { afterEach, beforeEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  digestInputs,
  requireCurrentTestWasm,
  STAMP_NAME,
  testWasmPath,
} from "../scripts/test-wasm-stamp";

const ARGS = ["build", "/repo/crates/scp-client-wasm", "--release", "--features", "testing"];
const FILES = ["Cargo.lock", "crates/scp-client-wasm/src/lib.rs"];
const WASM_BYTES = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

let repoRoot: string;
let outDir: string;

beforeEach(() => {
  repoRoot = mkdtempSync(join(tmpdir(), "scp-wasm-stamp-"));
  outDir = join(repoRoot, "out");
  mkdirSync(join(repoRoot, "crates/scp-client-wasm/src"), { recursive: true });
  mkdirSync(outDir);
  writeFileSync(join(repoRoot, "Cargo.lock"), "# lock\n");
  writeFileSync(join(repoRoot, "crates/scp-client-wasm/src/lib.rs"), "pub fn f() {}\n");
  writeFileSync(testWasmPath(outDir), WASM_BYTES);
});

afterEach(() => {
  rmSync(repoRoot, { recursive: true, force: true });
});

/** Writes the stamp a successful build over the current temporary tree would write. */
function stampCurrentTree(): void {
  const stamp = {
    schema: 1,
    args: ARGS,
    files: FILES,
    inputs: digestInputs(repoRoot, FILES, ARGS),
    wasm: createHash("sha256").update(WASM_BYTES).digest("hex"),
  };
  writeFileSync(join(outDir, STAMP_NAME), JSON.stringify(stamp));
}

test("a test wasm whose stamp matches the current inputs is accepted", () => {
  stampCurrentTree();
  expect(() => requireCurrentTestWasm(outDir, repoRoot, ARGS)).not.toThrow();
});

test("a test wasm with no stamp is refused with the build command", () => {
  expect(() => requireCurrentTestWasm(outDir, repoRoot, ARGS)).toThrow(
    /has no stamp.*`bun run build:wasm:test`/,
  );
});

test("a test wasm built before a source edit is refused with the build command", () => {
  stampCurrentTree();
  writeFileSync(join(repoRoot, "crates/scp-client-wasm/src/lib.rs"), "pub fn f() { g() }\n");
  expect(() => requireCurrentTestWasm(outDir, repoRoot, ARGS)).toThrow(
    /changed after the test wasm was built.*`bun run build:wasm:test`/,
  );
});

test("a test wasm built before a listed input was deleted is refused", () => {
  stampCurrentTree();
  rmSync(join(repoRoot, "Cargo.lock"));
  expect(() => requireCurrentTestWasm(outDir, repoRoot, ARGS)).toThrow(/changed after/);
});

test("a test wasm built with other wasm-pack arguments is refused", () => {
  stampCurrentTree();
  expect(() => requireCurrentTestWasm(outDir, repoRoot, ARGS.slice(0, -2))).toThrow(
    /other wasm-pack arguments/,
  );
});

test("a wasm file other than the one the stamp records is refused", () => {
  stampCurrentTree();
  writeFileSync(testWasmPath(outDir), new Uint8Array([...WASM_BYTES, 0x00]));
  expect(() => requireCurrentTestWasm(outDir, repoRoot, ARGS)).toThrow(/not the file its stamp/);
});

test("a missing test wasm is refused with the build command", () => {
  rmSync(testWasmPath(outDir));
  expect(() => requireCurrentTestWasm(outDir, repoRoot, ARGS)).toThrow(
    /does not exist.*`bun run build:wasm:test`/,
  );
});
