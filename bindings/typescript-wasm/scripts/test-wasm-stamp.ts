/**
 * The stamp that ties the test wasm (`tests/.wasm-test`) to the inputs it was built from.
 *
 * `bun scripts/build-wasm.ts --test` deletes the stamp before wasm-pack starts and
 * writes it only after the whole build, wasm-opt included, has succeeded. The real-wasm
 * suite's loader recomputes the stamp's digests and refuses the wasm when the stamp is
 * missing or any digest differs, so a bare `bun test` never runs against a wasm built
 * from another source tree, and never against a wasm an interrupted build left behind.
 *
 * Criterion: the input digest changes whenever an input that can change the built test
 * wasm changes, uncommitted edits included. The inputs:
 *   - every file cargo's dep-info for the build lists (`scp_client_wasm.d` in cargo's
 *     target directory): the exact source files rustc read, `include_str!` and
 *     `include_bytes!` targets included;
 *   - every non-ignored file under the directory of each workspace crate `cargo tree`
 *     reaches from scp-client-wasm over normal and build edges, for the wasm32 target
 *     with the `testing` feature: manifests, build scripts, and every source file,
 *     including one compiled only under a feature another build of the same target
 *     directory did not enable;
 *   - the root `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` and
 *     `.cargo/config.toml`;
 *   - the wasm-pack argv `buildArgs` returns for the test build;
 *   - the values of RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS and RUSTUP_TOOLCHAIN, which
 *     change the code rustc emits or the rustc that emits it, and of
 *     SCP_WASM_OPT_LEVEL, the level wasm-opt runs at.
 * The crate directories are a wider set than the files rustc reads: an edit to a crate's
 * own `tests/` or README changes the digest and asks for a rebuild that produces the
 * same wasm. That costs one rebuild and never accepts a stale wasm.
 *
 * The stamp records the file list, so the loader hashes those files without running
 * cargo or git. A new file can change the build only when an edit to a listed file
 * (a `mod` line, a manifest) names it, and that edit changes the digest.
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { CRATE_PATH, OUT_NAME } from "./wasm-build";

/** The stamp's file name inside the test wasm output directory. */
export const STAMP_NAME = "inputs.stamp.json";

/** Files outside any crate directory that decide what cargo builds. */
export const FIXED_INPUTS: readonly string[] = [
  "Cargo.toml",
  "Cargo.lock",
  "rust-toolchain.toml",
  ".cargo/config.toml",
];

export const STAMP_SCHEMA = 3;

/** Environment variables that change the wasm a build writes from unchanged sources. */
export const HASHED_ENV: readonly string[] = [
  "RUSTFLAGS",
  "CARGO_ENCODED_RUSTFLAGS",
  "RUSTUP_TOOLCHAIN",
  "SCP_WASM_OPT_LEVEL",
];

/** Each {@link HASHED_ENV} variable's value, or null when it is unset. */
export type BuildEnv = Readonly<Record<string, string | null>>;

/** The {@link HASHED_ENV} values in `env`, by default this process's environment. */
export function buildEnv(env: NodeJS.ProcessEnv = process.env): BuildEnv {
  return Object.fromEntries(HASHED_ENV.map((name) => [name, env[name] ?? null]));
}

/** The stamp's JSON content. */
export interface TestWasmStamp {
  readonly schema: number;
  /** The wasm-pack argv of the build. */
  readonly args: readonly string[];
  /** The {@link HASHED_ENV} values the build ran under. */
  readonly env: BuildEnv;
  /** Repository-relative input files, sorted. */
  readonly files: readonly string[];
  /** {@link digestInputs} over `files`, `args` and `env`. */
  readonly inputs: string;
  /** SHA-256 of the built `scp_client_wasm_bg.wasm`. */
  readonly wasm: string;
}

function sha256(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * The digest of the input files, the build argv and the {@link HASHED_ENV} values. A
 * file that does not exist hashes as a marker distinct from every content hash, so
 * deleting a listed file changes it.
 */
export function digestInputs(
  repoRoot: string,
  files: readonly string[],
  args: readonly string[],
  env: BuildEnv = buildEnv(),
): string {
  const hash = createHash("sha256");
  hash.update(`args\0${JSON.stringify({ args, env: HASHED_ENV.map((n) => env[n] ?? null) })}\n`);
  for (const file of [...files].sort()) {
    const path = join(repoRoot, file);
    const content = existsSync(path) ? sha256(readFileSync(path)) : "missing";
    hash.update(`${file}\0${content}\n`);
  }
  return hash.digest("hex");
}

/** The path of the built test wasm inside `outDir`. */
export function testWasmPath(outDir: string): string {
  return join(outDir, `${OUT_NAME}_bg.wasm`);
}

/** Deletes the stamp, so a build that does not finish leaves no stamp behind. */
export function removeStamp(outDir: string): void {
  rmSync(join(outDir, STAMP_NAME), { force: true });
}

function run(command: string, args: readonly string[], cwd: string): string {
  const result = spawnSync(command, args, { cwd, encoding: "utf8" });
  if (result.error || result.status !== 0) {
    throw new Error(
      `\`${command} ${args.join(" ")}\` failed: ${result.error?.message ?? result.stderr}`,
    );
  }
  return result.stdout;
}

/**
 * Repository-relative form of an absolute path, or undefined when the path is relative
 * (`cargo tree` also prints `(*)` and `(proc-macro)`) or lies outside the repository.
 */
function insideRepo(repoRoot: string, path: string): string | undefined {
  if (!isAbsolute(path)) {
    return undefined;
  }
  const rel = relative(repoRoot, path);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) {
    return undefined;
  }
  return rel.split(sep).join("/");
}

/** Every workspace crate directory the test build compiles, as cargo resolves it. */
function crateDirs(repoRoot: string): string[] {
  const tree = run(
    "cargo",
    [
      "tree",
      "-p",
      "scp-client-wasm",
      "-e",
      "normal,build",
      "--features",
      "testing",
      "--target",
      "wasm32-unknown-unknown",
      "--prefix",
      "none",
      "-f",
      "{p}",
    ],
    repoRoot,
  );
  const dirs = new Set<string>();
  for (const match of tree.matchAll(/\(([^()]+)\)/g)) {
    const rel = match[1] === undefined ? undefined : insideRepo(repoRoot, match[1]);
    if (rel !== undefined) {
      dirs.add(rel);
    }
  }
  if (!dirs.has(CRATE_PATH)) {
    throw new Error(`\`cargo tree -p scp-client-wasm\` did not name ${CRATE_PATH}`);
  }
  return [...dirs];
}

/** The repository files cargo's dep-info says rustc read for the cdylib build. */
function depInfoFiles(repoRoot: string): string[] {
  const metadata = JSON.parse(
    run("cargo", ["metadata", "--no-deps", "--format-version", "1"], repoRoot),
  ) as { target_directory?: unknown };
  if (typeof metadata.target_directory !== "string") {
    throw new Error("`cargo metadata` named no target_directory");
  }
  const depInfo = join(
    metadata.target_directory,
    "wasm32-unknown-unknown",
    "release",
    `${OUT_NAME}.d`,
  );
  if (!existsSync(depInfo)) {
    throw new Error(`cargo wrote no dep-info at ${depInfo}`);
  }
  // Make's dep-info syntax: `target: dep dep ...`, with a space in a path written `\ `.
  const text = readFileSync(depInfo, "utf8");
  const deps = text.slice(text.indexOf(": ") + 2);
  const files: string[] = [];
  for (const word of deps.split(/(?<!\\)\s+/)) {
    const rel = word === "" ? undefined : insideRepo(repoRoot, word.replaceAll("\\ ", " "));
    if (rel !== undefined) {
      files.push(rel);
    }
  }
  if (!files.some((file) => file.startsWith(`${CRATE_PATH}/`))) {
    throw new Error(`the dep-info at ${depInfo} lists no file of ${CRATE_PATH}`);
  }
  return files;
}

/** Repository-relative crate-directory files and fixed inputs, readable before cargo runs. */
export function collectSourceFiles(repoRoot: string): string[] {
  const dirs = crateDirs(repoRoot);
  const listed = run(
    "git",
    ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", ...dirs],
    repoRoot,
  )
    .split("\0")
    .filter((file) => file !== "");
  return [...new Set([...FIXED_INPUTS, ...listed])].sort();
}

/**
 * Every input file of the test build, repository-relative and sorted. `readDepInfo`
 * reads cargo's dep-info by default; a test passes a reader that needs no build.
 */
export function collectInputFiles(
  repoRoot: string,
  readDepInfo: (repoRoot: string) => string[] = depInfoFiles,
): string[] {
  return [...new Set([...collectSourceFiles(repoRoot), ...readDepInfo(repoRoot)])].sort();
}

/** The source digest taken before wasm-pack starts. */
export interface PreBuildInputs {
  readonly files: readonly string[];
  readonly digest: string;
}

/**
 * Writes the stamp for a test build that has fully succeeded and whose sources did not
 * change during it. `readDepInfo` as in {@link collectInputFiles}.
 */
export function writeStamp(
  outDir: string,
  repoRoot: string,
  args: readonly string[],
  before: PreBuildInputs,
  readDepInfo: (repoRoot: string) => string[] = depInfoFiles,
): void {
  const env = buildEnv();
  if (digestInputs(repoRoot, before.files, args, env) !== before.digest) {
    throw new Error(
      "a source file changed while the test wasm was building — run `bun run build:wasm:test` again",
    );
  }
  const files = collectInputFiles(repoRoot, readDepInfo);
  const stamp: TestWasmStamp = {
    schema: STAMP_SCHEMA,
    args,
    env,
    files,
    inputs: digestInputs(repoRoot, files, args, env),
    wasm: sha256(readFileSync(testWasmPath(outDir))),
  };
  writeFileSync(join(outDir, STAMP_NAME), `${JSON.stringify(stamp, null, 2)}\n`);
}

/**
 * Why the test wasm in `outDir` does not match the current inputs, or undefined when it
 * does. `args` is the argv the test build would run now, and `env` the {@link HASHED_ENV}
 * values it would run under.
 */
export function staleReason(
  outDir: string,
  repoRoot: string,
  args: readonly string[],
  env: BuildEnv = buildEnv(),
): string | undefined {
  const wasmPath = testWasmPath(outDir);
  if (!existsSync(wasmPath)) {
    return `the test wasm ${wasmPath} does not exist`;
  }
  const stampPath = join(outDir, STAMP_NAME);
  if (!existsSync(stampPath)) {
    return `the test wasm has no stamp at ${stampPath}, so no build of it finished`;
  }
  let stamp: Partial<TestWasmStamp>;
  try {
    stamp = JSON.parse(readFileSync(stampPath, "utf8")) as Partial<TestWasmStamp>;
  } catch (error) {
    return `the stamp ${stampPath} is not JSON: ${(error as Error).message}`;
  }
  if (
    stamp.schema !== STAMP_SCHEMA ||
    !Array.isArray(stamp.files) ||
    !Array.isArray(stamp.args) ||
    typeof stamp.env !== "object" ||
    stamp.env === null ||
    typeof stamp.inputs !== "string" ||
    typeof stamp.wasm !== "string"
  ) {
    return `the stamp ${stampPath} does not have schema ${STAMP_SCHEMA}`;
  }
  if (JSON.stringify(stamp.args) !== JSON.stringify(args)) {
    return "the test wasm was built with other wasm-pack arguments";
  }
  if (HASHED_ENV.some((name) => (stamp.env?.[name] ?? null) !== (env[name] ?? null))) {
    return `the test wasm was built under other values of ${HASHED_ENV.join(", ")}`;
  }
  if (digestInputs(repoRoot, stamp.files, args, env) !== stamp.inputs) {
    return "a source file, manifest, lockfile or toolchain file changed after the test wasm was built";
  }
  if (sha256(readFileSync(wasmPath)) !== stamp.wasm) {
    return "the test wasm is not the file its stamp records";
  }
  return undefined;
}

/**
 * Throws an error naming the build command when the test wasm in `outDir` is missing,
 * unstamped, or built from inputs other than the current ones.
 */
export function requireCurrentTestWasm(
  outDir: string,
  repoRoot: string,
  args: readonly string[],
): void {
  const reason = staleReason(outDir, repoRoot, args);
  if (reason !== undefined) {
    throw new Error(
      `${reason} — build the test wasm before the suite with \`bun run build:wasm:test\` in bindings/typescript-wasm (\`bun run test\` builds it and then runs \`bun test\`).`,
    );
  }
}
