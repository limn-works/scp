#!/usr/bin/env bun
/**
 * Builds the `@limn-works/scp-ts-wasm` wasm artifact via wasm-pack.
 *
 * Usage:
 *   bun scripts/build-wasm.ts          # production build -> src/wasm/
 *   bun scripts/build-wasm.ts --test   # test build (--features testing) -> tests/.wasm-test/
 *
 * The build is ALWAYS `--release` (ADR-057 Prereq-4); there is no `--dev`
 * path. See scripts/wasm-build.ts for the profile invariant the
 * check-release-only guard enforces.
 *
 * `SCP_WASM_OPT_LEVEL` (for example `-O1`) runs wasm-opt from PATH at that level in place of
 * wasm-pack's `-O`. On this module `-O1` took a sixth of the time and wrote 5% more bytes.
 * ci.yml sets it; a build that gets published leaves it unset.
 *
 * The test build also writes `tests/.wasm-test/inputs.stamp.json` after it has fully
 * succeeded; see scripts/test-wasm-stamp.ts for what the stamp covers and why.
 */

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  collectSourceFiles,
  digestInputs,
  type PreBuildInputs,
  removeStamp,
  STAMP_NAME,
  writeStamp,
} from "./test-wasm-stamp";
import {
  assertReleaseOnly,
  buildArgs,
  OUT_NAME,
  PROD_OUT_DIR,
  packageRootFromScript,
  repoRootFromPackageRoot,
  TEST_OUT_DIR,
} from "./wasm-build";

const test = process.argv.includes("--test");
const packageRoot = packageRootFromScript(import.meta.url);
const repoRoot = repoRootFromPackageRoot(packageRoot);

const args = buildArgs({ test, repoRoot, packageRoot });

// Defense-in-depth: the argv this process is about to run must itself satisfy
// the release-only invariant (the same shared check the standalone guard runs).
// A drift here (someone editing buildArgs to inject a dev profile) fails the
// build loudly rather than shipping a debug-assert wasm.
try {
  assertReleaseOnly(args);
} catch (error) {
  console.error(`FATAL: ${(error as Error).message}.`);
  process.exit(1);
}

const outDir = join(packageRoot, test ? TEST_OUT_DIR : PROD_OUT_DIR);
let before: PreBuildInputs | undefined;
if (test) {
  // A build that fails or is killed from here on leaves no stamp, so the suite's loader
  // refuses whatever wasm the build left in the directory. The source digest taken here
  // is compared again before the stamp is written, so an edit saved while cargo or
  // wasm-opt runs ends the build with no stamp.
  removeStamp(outDir);
  const files = collectSourceFiles(repoRoot);
  before = { files, digest: digestInputs(repoRoot, files, args) };
}

function run(command: string, argv: readonly string[]): void {
  console.log(`${command} ${argv.join(" ")}`);
  const result = spawnSync(command, argv, { stdio: "inherit", cwd: repoRoot });
  if (result.error) {
    console.error(`FATAL: could not launch ${command}: ${result.error.message}`);
    process.exit(1);
  }
  if ((result.status ?? 1) !== 0) {
    process.exit(result.status ?? 1);
  }
}

const optLevel = process.env.SCP_WASM_OPT_LEVEL;
if (optLevel) {
  // wasm-pack hands cargo whatever follows an option it does not know, `--features` among them.
  const [build = "build", ...rest] = args;
  run("wasm-pack", [build, "--no-opt", ...rest]);
  const wasm = join(outDir, `${OUT_NAME}_bg.wasm`);
  run("wasm-opt", [wasm, "-o", wasm, optLevel]);
} else {
  run("wasm-pack", args);
}

// Normalize the generated glue's wasm reference to a `./`-relative specifier so
// the bundler (tsup/esbuild) recognizes it as a sibling asset, copies the
// `.wasm` into dist/, and rewrites the URL to resolve relative to the emitted
// bundle (ADR-057 Slice-3: ship the `.wasm` as a sibling via
// `new URL('./..._bg.wasm', import.meta.url)`). wasm-pack emits it without the
// `./`, which esbuild treats as a bare specifier and would NOT copy.
const gluePath = join(outDir, `${OUT_NAME}.js`);
const glue = readFileSync(gluePath, "utf8");
const bareRef = `new URL('${OUT_NAME}_bg.wasm', import.meta.url)`;
const relativeRef = `new URL('./${OUT_NAME}_bg.wasm', import.meta.url)`;
if (glue.includes(bareRef)) {
  writeFileSync(gluePath, glue.replace(bareRef, relativeRef));
  console.log(`patched ${gluePath}: wasm reference is now './'-relative for bundler asset copy`);
} else if (!glue.includes(relativeRef)) {
  console.error(
    `FATAL: expected the wasm-bindgen glue to reference the wasm via \`${bareRef}\` (or the './'-relative form); found neither. wasm-pack output shape changed — the sibling-asset copy would silently break.`,
  );
  process.exit(1);
}
if (before !== undefined) {
  writeStamp(outDir, repoRoot, args, before);
  console.log(`wrote ${join(outDir, STAMP_NAME)}: the inputs this test wasm was built from`);
}
process.exit(0);
