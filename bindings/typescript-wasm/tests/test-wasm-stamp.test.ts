/**
 * The test-wasm stamp check, over a temporary repository and output directory, and the
 * real input list over this repository. No test here builds wasm: each writes a
 * stand-in wasm file, and a test that reads the real input list passes a dep-info
 * reader that returns nothing, so it needs no prior build.
 */

import { afterEach, beforeEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildEnv,
  collectInputFiles,
  digestInputs,
  requireCurrentTestWasm,
  STAMP_NAME,
  STAMP_SCHEMA,
  staleReason,
  testWasmPath,
  writeStamp,
} from "../scripts/test-wasm-stamp";
import { repoRootFromPackageRoot } from "../scripts/wasm-build";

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
    schema: STAMP_SCHEMA,
    args: ARGS,
    env: buildEnv(),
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

test("a test wasm built under other RUSTFLAGS is refused", () => {
  stampCurrentTree();
  const env = { ...buildEnv(), RUSTFLAGS: `${buildEnv().RUSTFLAGS ?? ""} -C opt-level=0` };
  expect(staleReason(outDir, repoRoot, ARGS, env)).toMatch(/built under other values of RUSTFLAGS/);
  expect(staleReason(outDir, repoRoot, ARGS)).toBeUndefined();
});

test("a source edit saved while the test wasm builds ends the build with no stamp", () => {
  const before = { files: FILES, digest: digestInputs(repoRoot, FILES, ARGS) };
  writeFileSync(join(repoRoot, "crates/scp-client-wasm/src/lib.rs"), "pub fn f() { g() }\n");
  expect(() => writeStamp(outDir, repoRoot, ARGS, before)).toThrow(
    /changed while the test wasm was building.*`bun run build:wasm:test` again/,
  );
  expect(existsSync(join(outDir, STAMP_NAME))).toBe(false);
});

// The package root in the form the CI self-test's binding-test-reads check accepts, and
// the repository root through the build scripts' own helper, as tests/support/load-wasm.ts
// derives it. The crates this test reads are the ones the typescript-wasm filter selects.
const PACKAGE_ROOT = fileURLToPath(new URL("../", import.meta.url));
const realRepoRoot = repoRootFromPackageRoot(PACKAGE_ROOT);
const noDepInfo = (): string[] => [];

test("the real input list covers the crate directories the test build compiles, and no others", () => {
  const files = collectInputFiles(realRepoRoot, noDepInfo);
  for (const file of [
    "Cargo.lock",
    "rust-toolchain.toml",
    "crates/scp-client-wasm/src/lib.rs",
    "crates/scp-mls/src/lib.rs",
    "crates/scp-protocol/src/lib.rs",
    "crates/scp-kel/Cargo.toml",
  ]) {
    expect(files).toContain(file);
  }
  expect(files.some((file) => file.startsWith("crates/scp-runtime/"))).toBe(false);
}, 30_000);

test("a stamp writeStamp writes over this repository is accepted there and refused over another tree", () => {
  const files = collectInputFiles(realRepoRoot, noDepInfo);
  const before = { files, digest: digestInputs(realRepoRoot, files, ARGS) };
  writeStamp(outDir, realRepoRoot, ARGS, before, noDepInfo);
  expect(staleReason(outDir, realRepoRoot, ARGS)).toBeUndefined();
  // The same stamp checked against a repository where one listed file differs.
  mkdirSync(join(repoRoot, "crates/scp-mls/src"), { recursive: true });
  writeFileSync(join(repoRoot, "crates/scp-mls/src/lib.rs"), "// another tree\n");
  expect(staleReason(outDir, repoRoot, ARGS)).toMatch(/changed after the test wasm was built/);
}, 30_000);
