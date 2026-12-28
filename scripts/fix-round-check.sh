#!/usr/bin/env bash
#
# The check a fix round runs before it pushes.
#
# WHAT THIS SCRIPT IS FOR. A fix round reads two to five review findings, edits the files
# those findings cite, writes a test, checks the result, formats, commits, and pushes.
# Alec set the target for that round on 2026-09-11: "fix rounds should take minues." The
# round misses that target when the agent assembles cargo flags itself, because the three
# flag mistakes below each cost between ten minutes and an hour on this machine, and the
# agent discovers the cost only after paying it.
#
#   1. Compiling the whole workspace. `cargo clippy --workspace --all-targets` with the
#      feature set the `rust-clippy` job of `.github/workflows/ci.yml` names compiles every
#      workspace member and every test target each one declares. That command is the
#      merge gate, and CI runs it on the pushed head. A fix agent that runs it locally
#      pays for it twice and blocks its own round on the local copy.
#   2. Compiling into a private target directory. `~/.cargo/config.toml` points every
#      worktree on this machine at one shared target directory, and a `CARGO_TARGET_DIR`
#      in the environment replaces it, which recompiles all 713 dependencies. Alec ruled
#      on that substitution on 2026-08-30, verbatim: "this is the reason we have a shared
#      build target, dummy."
#      `.docs/lessons/the-shared-target-directory-has-one-lock.md` records what that
#      directory costs a fix round today, and every measurement this file quotes.
#   3. Compiling on a compiler `rust-toolchain.toml` does not name. `RUSTUP_TOOLCHAIN`
#      replaces that file entirely, and a clippy run on the wrong compiler still exits 0,
#      because a lint the pinned release added reports as `unknown_lints`, which
#      `-D warnings` does not deny. The gate then passes and proves nothing.
#
# WHAT THIS SCRIPT RUNS, and the criterion that put each step in the list: a step belongs
# here when a fix agent's edit can falsify it in seconds of compute, and CI would
# otherwise report the failure twenty minutes later.
#
#   toolchain  `scripts/check-resolved-rustc.sh`, which compares the compiler this shell
#              resolves against the channel `rust-toolchain.toml` names. Measured at under
#              a second.
#   compile    `cargo check -p <crate> --all-targets` over the crates this run selects,
#              with the subset of the CI feature list those crates own, and one further
#              `cargo check --all-targets` for each entry of the EXTRA_FEATURE_CHECKS
#              array below: one per optional feature set that a cargo command in
#              `.github/workflows/ci.yml` names for a selected package. This is the step
#              that takes minutes, and the one whose cost the summary line reports.
#   format     `cargo fmt --all -- --check`, the command the `rust-fmt` job of
#              `.github/workflows/ci.yml` runs. Measured at 2.83 seconds over the whole
#              workspace on 2026-09-13, and at more than three and a half minutes the same
#              day while another worktree's `cargo check` held the build lock, because
#              `cargo fmt` resolves the workspace through a full `cargo metadata` first.
#              rustfmt reads `rustfmt.toml`, so this step checks a change to that file
#              over every crate the manifests name.
#   gates      Every enforcement script the GATES array below names, each of which
#              compiles nothing and links nothing. Measured together at 47 seconds on
#              2026-09-13, one run each, over the 28 that array held that day.
#
# WHAT THIS SCRIPT CANNOT SHORTEN. Every worktree on this machine compiles into one shared
# target directory, and that directory has one build lock. Measured on 2026-09-13:
# `cargo check -p scp-protocol --all-targets` in a fresh worktree took 29 minutes 40
# seconds, of which 23 minutes 16 seconds was waiting for that lock behind another
# worktree's cargo, and 6 minutes 24 seconds was compiling. Every cargo command this script
# runs joins that one queue, so the summary line's seconds report a wait as readily as
# work. When cargo prints "Blocking waiting for file lock on build directory", the run is
# queued rather than compiling, and starting a second cargo command beside it lengthens the
# queue. `.docs/lessons/the-shared-target-directory-has-one-lock.md` records the whole
# decomposition, including the editor that queues on the same lock from another project.
#
# WHAT THIS SCRIPT DOES NOT RUN. THE CRITERION for this list: a command that a job of
# `.github/workflows/ci.yml` runs over a file a fix round can change, and that no step
# above starts. A green result from this script establishes nothing about any of them.
# After the summary, this script prints one line under the literal prefix `NOT CHECKED`
# for each entry below that this branch's changed files or this run's crate set reach,
# naming the directory and the file count or the packages, so a fix agent reads which of
# its own edits went unread rather than inferring it from this comment. Items 1, 2 and the
# `cargo doc`, `cargo deny` and `docker build` half of item 6 hold for every run whatever
# the branch changed, so the summary's `skipped` clause names them once instead.
#
#   1. `cargo nextest`, `cargo test` and `cargo build`, in every form, narrowed or not.
#      Each links one binary per test target, and every freshly written executable on
#      macOS pays a Gatekeeper assessment on its first exec: measured on 2026-09-13,
#      203 ms from queue to scan finished for a 16 KB binary, and 0 further assessments
#      on later execs of the same bytes. That cost per binary is small, but the link step
#      is not, and a workspace nextest links dozens. On 2026-09-11 that queue reached 31
#      minutes per item and a fix round died inside it.
#   2. `cargo clippy`, in every form. The compile step runs `cargo check`, which reports
#      no clippy lint at all, so a `clippy::needless_borrow` in the file this round edited
#      passes here and fails in the `rust-clippy` job. That job is the merge gate, and it
#      also reads `.clippy.toml`, which is why this script treats no change to that file
#      as checkable.
#   3. The reverse dependencies of the crates the compile step selects. `cargo check -p`
#      compiles the named packages alone, so a changed public signature in `scp-protocol`
#      compiles here and fails to compile `scp-runtime` in CI.
#   4. Every per-language lint, type check and test lane: ruff and pytest over
#      `bindings/python/`, biome and `tsc` and `bun test` over `bindings/typescript/` and
#      `bindings/typescript-wasm/`, the scaffold build over `scaffolds/`, ktlint and
#      detekt and the Gradle test task over `bindings/kotlin/`, SwiftLint and SwiftFormat
#      and `swift build` over `bindings/swift/`, and `cargo check` inside `fuzz/` on the
#      nightly `fuzz/rust-toolchain.toml` names. Four of the gates below read files under
#      those directories, each for one property of its own, and a gate that reads one
#      property is not a lint of that language.
#   5. The uncommitted half of a working tree, for one gate.
#      `scripts/check-cross-layer.sh` decides from
#      `git diff <merge base with origin/main>...HEAD`, which holds no uncommitted edit,
#      so its pass covers the committed half alone. It is the one gate in the list below
#      that reads a diff range, and every other gate in that list reads the working tree.
#   6. Every compile of a crate source that the native `cargo check` above does not
#      reach. `cargo check -p … --target wasm32-unknown-unknown` over scp-alloc,
#      scp-clock, scp-crypto, scp-did, scp-kel, scp-protocol, scp-participant, scp-relay-client,
#      scp-mls, scp-client, scp-event-log and scp-client-wasm, which the `wasm-protocol` job runs and which
#      rejects a host-only API a native check accepts; `wasm-pack test` over
#      scp-client-wasm, which the `wasm-test` job runs; `cargo doc --workspace --no-deps
#      --document-private-items`, which the `rust-doc` job runs and which reports the
#      broken intra-doc links `cargo check` never reports; `cargo deny`, which the
#      `rust-deny` job runs over `deny.toml` and the lockfile; and the `docker build` of
#      `Dockerfile`, which the `docker-image` job runs; and `scripts/check-wheel-loads.py`
#      over each Python wheel maturin builds, which the `native-c-manylinux-aarch64` job
#      runs inside the manylinux_2_28 image. Each compiles a crate graph into
#      a target directory this script's `cargo check` never writes, so each costs a cold
#      build on first use, and the step criterion above admits a step a fix agent's edit
#      falsifies in seconds.
#   7. Every suite a job of `.github/workflows/ci.yml` runs over `.github/` or over
#      `scripts/`. Running a gate below against this repository's own files does not
#      duplicate that gate's fixture suite: the gate reads a clean tree and passes, and
#      the suite feeds it the planted violation that proves it still rejects. The suites,
#      by the job that runs each: `scripts/tests/cross-layer/run-tests.sh` in
#      `cross-layer`; `scripts/tests/bridge-symmetry/run-tests.sh` in `source-checks`;
#      `scripts/test_check_sdk_coverage.py`, `scripts/tests/call-invariants/` and
#      `scripts/tests/summarize-cargo-timings/` in `source-checks`;
#      `scripts/tests/toolchain-wiring/run-tests.sh`,
#      `scripts/tests/pre-commit-merge/run-tests.sh`,
#      `scripts/tests/rust-toolchain-action/run-tests.sh`,
#      `scripts/tests/cargo-fetch-action/run-tests.sh`,
#      `scripts/tests/pre-commit-clippy-scope/run-tests.sh` and
#      `scripts/tests/workflow-compile-steps/run-tests.sh` in `toolchain-wiring-cases`;
#      `scripts/tests/fix-round-check/run-tests.sh` in `fix-round-check-selftest`;
#      `scripts/tests/agent-verdict-criterion/run-tests.sh` in `docs-checks`;
#      `scripts/tests/examples-compile/run-tests.sh` in `rust-clippy`;
#      `scripts/tests/deleted-primitives/run-tests.sh` in `source-checks`;
#      `scripts/tests/standalone-crates/run-tests.sh` in `standalone-crates`;
#      `scripts/tests/deny-bans/run-tests.sh` in `rust-deny`;
#      `scripts/tests/ci-gate/run-tests.sh` in `docs-checks` and
#      `ci-workflow-selftest`; and `scripts/tests/signing-guard/run-tests.sh` in
#      `ci-workflow-selftest`. The
#      fix-round-check one runs the whole gate list below against this repository, so
#      running it from inside this script would run that list twice in one invocation.
#      TWO OF THESE SUITES read a workflow file of this repository rather than one their
#      own fixture wrote: `scripts/tests/ci-gate/run-tests.sh`, whose
#      `ci_gate_selftest.py` resolves `REPO / ".github/workflows/ci.yml"` and asserts the
#      job structure that file declares, and `scripts/tests/fix-round-check/run-tests.sh`,
#      whose case 23 reads `.github/workflows/ci.yml` to hold the `scripts/` entry of
#      UNRUN_LANES to the programs that file starts. A THIRD AND A FOURTH read a file under
#      `.github/` that is not a workflow: `scripts/tests/rust-toolchain-action/run-tests.sh`
#      runs `.github/actions/rust-toolchain/install.sh` against a stub rustup, and
#      `scripts/tests/cargo-fetch-action/run-tests.sh` runs
#      `.github/actions/cargo-fetch/fetch.sh` against a stub cargo. The
#      `.github/` entry of UNRUN_LANES names those four and no other, because a suite whose
#      every input under `.github/` is a file its own fixture wrote cannot be reddened by a
#      change to `.github/`.
#      `scripts/tests/signing-guard/run-tests.sh` is the suite that shape excludes: it
#      creates fixture directories under `mktemp -d`, runs
#      `scripts/assert-nonempty-signing-set.sh` against them, and reads no file of
#      `.github/workflows/`, so an edit to the three signing jobs of
#      `.github/workflows/release.yml` leaves it green. The `scripts/` entry names it,
#      because the script it tests lives under `scripts/`.
#      `scripts/tests/fix-round-check/run-tests.sh` holds the `scripts/` entry of
#      UNRUN_LANES below to this list: its case 23 reads every `scripts/` program that
#      `.github/workflows/ci.yml` starts with `bash`, `python3`, `python3.12`, `python3.12
#      -m pytest` or a `./` path, on a one-line `run:` step or on any line of a `run: |`
#      block, subtracts the GATES and GATES_NOT_RUN arrays below, and fails when that entry
#      names fewer than what remains. The entry also names the four programs that remain
#      and are neither a gate nor a suite. GATES_NOT_RUN is subtracted because case 22d holds
#      each of its unstarted entries to an item of this list instead, and case 22c holds a
#      branch that edits any unstarted entry to a NOT CHECKED line naming that entry.
#   8. Both assertions of `scripts/check-examples-compile.sh`, which the `rust-clippy` job
#      runs and GATES_NOT_RUN below lists. Assertion 1 runs `cargo clippy -p <owner>
#      --example <name> -- -D warnings` without `--no-deps`, so it lints each example
#      target and every workspace library that example compiles, under the example owner's
#      dev-target feature set rather than the unified feature set of the workspace clippy
#      step. Assertion 2 runs `cargo package --list -p` on every workspace package and
#      fails when that command fails, as it does on a readme key naming a missing file, or
#      when a published `examples/NAME.rs` or `examples/NAME/main.rs` file is no example
#      target's source. Assertion 1 also scans source: each example target's source file
#      and every `.rs` file under the `examples/` directory of every workspace package,
#      including a package with no example target, and it fails on code it cannot show
#      compiles on the Linux `rust-clippy` runner. `scripts/check-examples-compile.sh` is
#      the one statement of the rules that scan applies. No run starts that
#      gate, so this script prints up to four NOT CHECKED lines for it. A run that
#      compiles at least one crate prints the assertion 2 line, naming every crate it
#      compiled. That run also prints the
#      assertion 1 line when at least one crate it compiled is a package some example
#      target compiles, and names only those packages, and prints the source-scan line
#      when at least one crate it compiled owns an example target or holds an `examples/`
#      directory, and names only those packages. A run that cannot read the example
#      targets out of cargo metadata prints the assertion 1 line and the source-scan line
#      over every crate it compiled, each with a clause saying some of them may have no
#      example target.
#      A run that compiles no crate prints none of these three lines. A branch that edits
#      `scripts/check-examples-compile.sh`, or any other GATES_NOT_RUN entry this run never
#      starts, gets one more line naming that edit, whatever it compiled.
#   9. `scripts/check-build-script-rerun.py`, which GATES_NOT_RUN below lists and which
#      the `rust-build-pyo3-production`, `rust-shipped-napi-addon` and
#      `rust-build-uniffi-library` jobs run after their builds. It runs a `cargo build`,
#      makes a file in each package whose build script ran newer than that run, and builds
#      again, failing when the second build recompiles a workspace unit. Both builds are
#      item 1's `cargo build`, so no run starts it, and a branch that edits it gets the
#      line item 8 describes for an edited GATES_NOT_RUN entry.
#  10. `scripts/check-standalone-crates.sh`, which GATES_NOT_RUN below lists and which the
#      `standalone-crates` job runs after `scripts/tests/standalone-crates/run-tests.sh`.
#      It runs `cargo clippy -- -D warnings`, `cargo test` and `cargo tree` over every
#      standalone Cargo workspace under `templates/` and `scaffolds/`, crates no `-p`
#      compile above reaches, so no run starts it, and a branch that edits it gets the
#      line item 8 describes for an edited GATES_NOT_RUN entry.
#  11. `scripts/check-release-pointer.sh`, which GATES_NOT_RUN below lists. The
#      `conformance` job of `.github/workflows/release.yml` runs it over the build's
#      NODE_LIST_POINTER. It compiles scp-protocol's `release_pointer` test with
#      `cargo test`, so no run starts it, and a branch that edits it gets the line
#      item 8 describes for an edited GATES_NOT_RUN entry.
#
# USAGE
#   bash scripts/fix-round-check.sh [crate ...]
#
# Naming no crate makes the script derive the crate set from the files this branch
# changed, and print which crates it derived. Naming a crate that the workspace does not
# hold fails the run rather than checking a smaller set than the caller asked for. Naming
# a set narrower than the branch's own changed files compiles the set the caller asked
# for, and names in the summary every package the branch changed that this run left
# uncompiled.
#
# EXIT. 0 when every step this script ran exited 0. 1 when any step exited non-zero, when
# a named crate is absent from the workspace, when a gate script this list names does not
# exist, and when this branch changed a file that every workspace member compiles against
# while changing no file inside a workspace crate. No `-p`-narrowed `cargo check` covers
# that last shape, so a run that reported it as a skip would exit 0 having compiled zero
# lines of a change that recompiles every member.
#
# The toolchain step is a precondition rather than one failure among several: a compile on
# a compiler the pin does not name reports lints that CI will not report and misses lints
# that CI will, so the script exits on that failure and starts no cargo command. Every
# later step runs even after an earlier one fails, so one round reports every failure
# rather than only the first.

set -uo pipefail

if ! cd "$(dirname "$0")/.."; then
    printf 'fix-round-check: this script could not enter its own repository root, so it checked nothing.\n' >&2
    exit 1
fi
REPO_ROOT=$(pwd -P)

# ── The environment the rest of this script runs in ──────────────────────────────────
#
# Both variables below are removed rather than reported, because a fix agent that receives
# a report has to act on it and rerun, and the correct action is the same every time.
# `scripts/check-resolved-rustc.sh` below then reports the compiler that remains, so
# removing the variable does not hide a compiler the pin does not name.
toolchain_note="RUSTUP_TOOLCHAIN was already unset"
if [[ -n ${RUSTUP_TOOLCHAIN:-} ]]; then
    toolchain_note="unset RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN, so rustup reads rust-toolchain.toml"
    unset RUSTUP_TOOLCHAIN
fi

target_note="CARGO_TARGET_DIR was already unset"
if [[ -n ${CARGO_TARGET_DIR:-} ]]; then
    target_note="unset CARGO_TARGET_DIR=$CARGO_TARGET_DIR, so cargo's own configuration selects the shared cache"
    unset CARGO_TARGET_DIR
fi

if ! command -v cargo >/dev/null 2>&1; then
    printf 'fix-round-check: cargo is not on PATH, so this script compiled nothing and checked no formatting. Install rustup from https://rustup.rs, which reads rust-toolchain.toml.\n' >&2
    exit 1
fi

# `timeout` bounds the `cargo metadata` call below and each of the 33 gates, so 34 call
# sites depend on it. macOS ships neither `timeout` nor `gtimeout`, Homebrew's coreutils
# supplies both names, and `.mise.toml` provisions neither, so a checkout that installed
# only the prerequisites README.md lists has no such program. Without this guard every gate
# would exit 127, and the run would print 33 blocks reading "timeout: command not found"
# and report 30 enforcement violations that do not exist.
TIMEOUT=timeout
command -v "$TIMEOUT" >/dev/null 2>&1 || TIMEOUT=gtimeout
if ! command -v "$TIMEOUT" >/dev/null 2>&1; then
    printf 'fix-round-check: neither timeout nor gtimeout is on PATH, and this script bounds its cargo metadata call and every gate with one of them, so it checked nothing. Install GNU coreutils (brew install coreutils), then run this script again.\n' >&2
    exit 1
fi

# The interpreter eleven of the gates below run under, and the one that reads the dependency
# declarations out of `cargo metadata`'s JSON for the compile step's feature set. It is
# resolved here rather than beside the gate list because the compile step runs first.
PYTHON=python3.12
command -v "$PYTHON" >/dev/null 2>&1 || PYTHON=python3

# ── Precondition: the compiler this shell resolves ───────────────────────────────────
#
# `scripts/check-resolved-rustc.sh` holds the comparison for every caller in this
# repository, so this script reads its answer rather than restating the expression that
# reads the channel out of rust-toolchain.toml. It prints one line per finding and exits
# non-zero when the compiler answering here is not the version the pin names.
#
# This runs before any cargo command, and its failure ends the run. A `cargo check` on
# another compiler compiles into a separate hash space of the shared target directory,
# reports lints the pinned release does not report, and passes over lints it does, so the
# result answers a question the merge gate did not ask.
printf '── toolchain: bash scripts/check-resolved-rustc.sh\n'
toolchain_t0=$(date +%s)
if ! bash scripts/check-resolved-rustc.sh; then
    printf '\nfix-round-check: the compiler this shell resolves is not the one rust-toolchain.toml names, so this script started no cargo command and ran no gate. Fix the cause the line above names, then run this script again.\n' >&2
    exit 1
fi
toolchain_t1=$(date +%s)

# The directory cargo compiles into, for the summary line. `cargo metadata --no-deps
# --offline` reads the manifests and the lockfile and compiles nothing: measured three
# times in a row at 68, 68, and 72 ms on 2026-09-13. The same command under a concurrent
# `cargo check` of another worktree took two and a half minutes on the same day, for a
# reason that measurement did not establish, so the call carries a 60-second bound. The
# value it produces names a directory in one line of output and decides nothing, so a bound
# that expires prints that it expired and the run continues.
# `timeout` returns 124 for its own bound and the command's own status otherwise, and the
# two mean different things to a reader: 124 says the queue held the call, while a manifest
# cargo rejects makes it exit 1 in well under a second. An earlier revision printed the
# timeout message for both, which pointed a reader at the build lock while its own manifest
# was the fault.
metadata_rc=0
metadata=$("$TIMEOUT" 60 cargo metadata --no-deps --format-version 1 --offline 2>/dev/null) || metadata_rc=$?
if [[ $metadata_rc -eq 0 ]]; then
    target_dir=$(printf '%s' "$metadata" | sed -nE 's/.*"target_directory":"([^"]*)".*/\1/p')
    [[ -n $target_dir ]] || target_dir="(cargo metadata named no target directory)"
elif [[ $metadata_rc -eq 124 ]]; then
    target_dir="(cargo metadata did not answer within 60s, so this line names no target directory)"
else
    target_dir="(cargo metadata exited $metadata_rc, so this line names no target directory)"
fi

# ── The crate set ────────────────────────────────────────────────────────────────────
#
# Each workspace member's directory maps to its package name. The map is read from the
# manifests rather than from the directory names, because four members sit under
# `crates/scp-ffi/` whose directory names differ from their package names.
declare -a MANIFEST_DIRS=()
declare -a MANIFEST_NAMES=()
while IFS= read -r manifest; do
    name=$(sed -nE 's/^name[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$manifest" | head -n 1)
    [[ -n $name ]] || continue
    MANIFEST_DIRS+=("$(dirname "$manifest")")
    MANIFEST_NAMES+=("$name")
done < <(find crates -maxdepth 3 -name Cargo.toml -type f | sort)

if [[ ${#MANIFEST_NAMES[@]} -eq 0 ]]; then
    printf 'fix-round-check: no Cargo.toml under crates/, so this script could not resolve any crate.\n' >&2
    exit 1
fi

crate_exists() {
    local want=$1 n
    for n in "${MANIFEST_NAMES[@]}"; do
        [[ $n == "$want" ]] && return 0
    done
    return 1
}

# The package that owns a path, or the empty string. The longest matching manifest
# directory wins, so `crates/scp-ffi/napi/src/lib.rs` resolves to the napi package rather
# than to `scp-ffi`.
crate_of_path() {
    local path=$1 best="" best_len=0 i dir
    for i in "${!MANIFEST_DIRS[@]}"; do
        dir=${MANIFEST_DIRS[$i]}
        if [[ $path == "$dir"/* ]] && (( ${#dir} > best_len )); then
            best=${MANIFEST_NAMES[$i]}
            best_len=${#dir}
        fi
    done
    printf '%s' "$best"
}

# The files this branch changed: everything the working tree holds that differs from
# HEAD, plus every file the commits since the merge base with origin/main touched. A fix
# round runs this script with edits uncommitted, with edits committed, and with both.
#
# A FAILURE HERE ENDS A RUN THAT NAMED NO CRATE. An earlier revision discarded both git
# errors, so a checkout holding no `origin/main` ref — a single-branch clone, or an
# extracted tarball — produced an empty file list, an empty crate set, a skipped compile
# step, and exit 0. That is the shape this whole script exists to prevent: a green result
# that compiled nothing, on a branch whose commits changed crate sources. A run that named
# its own crates compiles that set either way, and states in its summary that it could not
# read the branch's files, so its NOT CHECKED lines are absent rather than empty.
#
# BOTH HALVES PASS `--no-renames`, AND A MOVE BETWEEN CRATES IS WHY. Git reports a rename
# as one filepair: `git status --porcelain` prints `R  <origin> -> <destination>`, and
# `git diff --name-only` prints the destination alone. An earlier revision read both that
# way and dropped every origin path, so `git mv crates/scp-protocol/src/foo.rs
# crates/scp-runtime/src/foo.rs` derived `scp-runtime` alone: `scp-protocol` kept the
# `mod foo;` naming a file it no longer holds, this script compiled none of it, no
# NOT CHECKED line named it, and the run exited 0. `--no-renames` makes git report the
# move as a delete of the origin and an addition of the destination, so `crate_of_path`
# sees both paths and both packages reach the derived set. The origin path also stops the
# `sed` below from having to strip a ` -> ` separator, which a file name holding that
# three-character sequence would otherwise lose its own prefix to.
changed_files() {
    local status base
    if ! status=$(git -C "$REPO_ROOT" status --porcelain --no-renames); then
        printf 'fix-round-check: git status failed in %s, so this script could not read which files this branch changed.\n' "$REPO_ROOT" >&2
        return 1
    fi
    printf '%s\n' "$status" | sed -E 's/^.{3}//'
    if ! base=$(git -C "$REPO_ROOT" merge-base HEAD origin/main 2>/dev/null); then
        printf 'fix-round-check: this checkout holds no merge base between HEAD and origin/main, so this script could not read which files this branch changed. Fetch origin/main, and this run derives its crate set and names every change it leaves unchecked.\n' >&2
        return 1
    fi
    git -C "$REPO_ROOT" diff --name-only --no-renames "$base" HEAD
}

# The paths the working tree holds uncommitted, counted for the cross-layer note below.
# `--no-renames` for the reason `changed_files` above gives: a staged move counts as the
# two paths the gate below reads neither of, rather than as one.
uncommitted_count=0
if uncommitted=$(git -C "$REPO_ROOT" status --porcelain --no-renames 2>/dev/null); then
    uncommitted_count=$(printf '%s\n' "$uncommitted" | sed '/^[[:space:]]*$/d' | wc -l | tr -d ' ')
fi

# NOTES holds one entry per change of this branch that no step of this run reads. The
# summary prints each under the literal prefix `NOT CHECKED`, because a fix agent reads the
# last lines of this output and pushes on them.
declare -a NOTES=()

# `changed_files` runs on every invocation rather than only on the derivation, because
# every NOT CHECKED line is computed from its answer. `set -o pipefail` is on, so a failing
# `changed_files` propagates through `sort -u`.
changed_rc=0
CHANGED=$(changed_files | sort -u) || changed_rc=$?

# The packages that own a newline-separated list of paths, each package named once.
crates_from_paths() {
    local paths=$1 f owner seen c
    declare -a found=()
    while IFS= read -r f; do
        [[ -n $f ]] || continue
        owner=$(crate_of_path "$f")
        [[ -n $owner ]] || continue
        seen=0
        for c in ${found[@]+"${found[@]}"}; do
            [[ $c == "$owner" ]] && seen=1
        done
        [[ $seen -eq 0 ]] && found+=("$owner")
    done <<< "$paths"
    printf '%s\n' ${found[@]+"${found[@]}"}
}

declare -a DERIVED=()
if [[ $changed_rc -eq 0 ]]; then
    while IFS= read -r c; do
        [[ -n $c ]] || continue
        DERIVED+=("$c")
    done < <(crates_from_paths "$CHANGED")
fi

declare -a CRATES=()
crate_source=""
if [[ $# -gt 0 ]]; then
    crate_source="named by the caller"
    for c in "$@"; do
        if ! crate_exists "$c"; then
            printf 'fix-round-check: %s is not a package in this workspace, so this script checked nothing. Run it with a package name from crates/*/Cargo.toml.\n' "$c" >&2
            exit 1
        fi
        CRATES+=("$c")
    done
    if [[ $changed_rc -ne 0 ]]; then
        NOTES+=("which files this branch changed: the line above states why this run could not read them, so this run names no unchecked change of its own")
        # One gate below decides from the same ref this derivation could not read, and it
        # reads an unresolvable range as an empty diff rather than as an error:
        # `scripts/check-cross-layer.sh` sets its range to `origin/main...HEAD`, runs
        # `git diff "$DIFF_RANGE" … 2>/dev/null || true`, and on the empty result prints
        # "PASSED: Cross-layer check not applicable." and exits 0. A checkout that
        # resolves no `origin/main` therefore contributes that gate's pass to the count
        # below over code the gate never read, and no other line of this output says so.
        NOTES+=("scripts/check-cross-layer.sh, for the whole of this run: that gate diffs against origin/main, this checkout resolves no such ref, and the gate reads the empty diff a missing ref yields as 'not applicable' and exits 0, so its pass in the gate count below covers no line of this branch")
    else
        # A caller-named set narrower than the branch's own edits compiles less than the
        # branch changed. The caller asked for that set, and no other line of this output
        # would say which of the branch's packages went uncompiled.
        declare -a UNNAMED=()
        for d in ${DERIVED[@]+"${DERIVED[@]}"}; do
            seen=0
            for c in "${CRATES[@]}"; do
                [[ $c == "$d" ]] && seen=1
            done
            [[ $seen -eq 0 ]] && UNNAMED+=("$d")
        done
        if [[ ${#UNNAMED[@]} -gt 0 ]]; then
            NOTES+=("$(IFS=' '; printf '%s' "${UNNAMED[*]}"): this branch changed files these packages own, and the caller named a crate set that leaves them out, so this run compiled none of them")
        fi
    fi
else
    crate_source="derived from the files this branch changed"
    if [[ $changed_rc -ne 0 ]]; then
        printf 'fix-round-check: the line above names why this script could not derive a crate set, so it compiled nothing and ran no gate.\n' >&2
        exit 1
    fi
    CRATES=(${DERIVED[@]+"${DERIVED[@]}"})
fi

# ── The changes this run reads no file of ────────────────────────────────────────────
#
# THE CRITERION for this list: a file that no `crates/<member>` directory holds and that
# every workspace member's compile reads, so a `cargo check` narrowed with `-p` proves
# nothing about a change to it. `Cargo.toml` carries the `[workspace.dependencies]` table
# every member's manifest inherits from, `Cargo.lock` fixes the version cargo resolves for
# each of those, `rust-toolchain.toml` names the compiler every member compiles on, and
# `.cargo/config.toml` sets the flags cargo passes to every rustc it starts.
#
# `rustfmt.toml` and `.clippy.toml` are absent from this list on purpose. The format step
# runs `cargo fmt --all` over every crate the manifests name, so this script checks a
# `rustfmt.toml` change in full. `.clippy.toml` changes what `cargo clippy` reports, and
# item 2 of the DOES-NOT-RUN list above already states that this script runs no clippy.
WORKSPACE_WIDE_INPUTS=(
    Cargo.toml
    Cargo.lock
    rust-toolchain.toml
    .cargo/config.toml
)

declare -a CHANGED_WIDE=()
if [[ $changed_rc -eq 0 ]]; then
    while IFS= read -r f; do
        [[ -n $f ]] || continue
        for w in "${WORKSPACE_WIDE_INPUTS[@]}"; do
            [[ $f == "$w" ]] && CHANGED_WIDE+=("$f")
        done
    done <<< "$CHANGED"
fi
wide_list=""
[[ ${#CHANGED_WIDE[@]} -gt 0 ]] && wide_list=$(IFS=' '; printf '%s' "${CHANGED_WIDE[*]}")

# THE CRITERION for this list: a directory whose sources a job of
# `.github/workflows/ci.yml` lints, type-checks, or tests with a program no step of this
# script starts. Each entry names the directory, then the programs, then the jobs that run
# them, so a reader acts on the line without opening the workflow file.
#
# `crates/` is absent because the compile, format and gate steps above read it, and the
# Rust commands they still leave unrun are the same for every run, which is why items 1,
# 2, 3 and 6 of the DOES-NOT-RUN list state them once rather than per changed file. The
# lines that name the packages a given run selected are computed below rather than listed
# here: the sibling-feature line, the reverse-dependency line, the three
# scripts/check-examples-compile.sh lines, the wasm line and the workspace-wide-input line.
UNRUN_LANES=(
    # An entry of its own, so a pull request that edits another `scripts/` entry does not
    # rewrite it; the loop below prints every entry a changed path matches, in any order.
    "scripts/|scripts/check-vendor-copy.py --self-test, which the docs-checks job of .github/workflows/ci.yml runs"
    "bindings/python/|ruff and pytest, which the python-lint and python-test jobs of .github/workflows/ci.yml run"
    "bindings/typescript/|biome, tsc and bun test, which the typescript-check job of .github/workflows/ci.yml runs"
    "bindings/typescript-wasm/|the wasm build and its lint, which the typescript-wasm-check job of .github/workflows/ci.yml runs"
    "scaffolds/|the scaffold build, check and lint, which the scaffold-typescript-web-check job of .github/workflows/ci.yml runs, and the clippy, tests and feature check of every standalone Rust crate under scaffolds/, which scripts/check-standalone-crates.sh in the standalone-crates job runs"
    "templates/|the clippy, tests and feature check of every standalone Rust crate under templates/, which scripts/check-standalone-crates.sh in the standalone-crates job of .github/workflows/ci.yml runs"
    "bindings/kotlin/|ktlint, detekt and the Gradle test task, which the kotlin-lint and kotlin-test jobs of .github/workflows/ci.yml run"
    "bindings/swift/|SwiftLint, SwiftFormat and swift build, which the swift-lint and swift-build-test jobs of .github/workflows/ci.yml run, and scripts/tests/xcframework-cwd/run-tests.sh, which the toolchain-wiring-cases job runs against bindings/swift/build-xcframework.sh and scripts/generate-uniffi-kotlin.sh"
    "fuzz/|cargo check inside fuzz/ on the nightly fuzz/rust-toolchain.toml names, which the fuzz-build job of .github/workflows/ci.yml runs"
    ".github/|scripts/tests/ci-gate/run-tests.sh, whose docs group the docs-checks job and whose rest group the ci-workflow-selftest job of .github/workflows/ci.yml run and whose ci_gate_selftest.py asserts the job structure this repository's own workflow files declare, scripts/tests/fix-round-check/run-tests.sh, which the fix-round-check-selftest job runs and whose case 23 reads .github/workflows/ci.yml itself, so adding a suite invocation to that file turns that case red, scripts/tests/rust-toolchain-action/run-tests.sh, which the toolchain-wiring-cases job runs against .github/actions/rust-toolchain/install.sh, the toolchain install step every Rust job of .github/workflows/ci.yml runs, and scripts/tests/cargo-fetch-action/run-tests.sh, which the toolchain-wiring-cases job runs against .github/actions/cargo-fetch/fetch.sh, the step every Rust job runs to download its crates and take cargo offline. Those four are every suite a change under .github/ can turn red: every other suite the ci-workflow-selftest and toolchain-wiring-cases jobs run feeds its gate a workflow file its own fixture wrote. Three gates this run did start read a workflow file, each for rules of its own and none as coverage of a workflow edit: scripts/check-workflow-compile-steps.py reads every workflow for its cache-group and bindgen rules, scripts/check-toolchain-wiring.sh reads them for its container-build and paths-filter rules, and scripts/check-shipped-feature-graph.sh reads build-matrix.yml and release.yml for the cargo invocations that ship an artifact"
    "scripts/|the suites that .github/workflows/ci.yml runs over this directory: scripts/check-test-shard-features.py and its --self-test in the rust-test job, scripts/check-build-script-rerun.py and its --self-test in the rust-build-pyo3-production job and without it in the rust-shipped-napi-addon and rust-build-uniffi-library jobs, scripts/check-publish-graph.py --self-test in the protocol-deps job, scripts/check-test-vectors-p256.py --self-test in the docs-checks job, scripts/tests/cross-layer/run-tests.sh in the cross-layer job, scripts/tests/bridge-symmetry/run-tests.sh in the source-checks job, scripts/test_check_sdk_coverage.py, scripts/tests/call-invariants/ and scripts/tests/summarize-cargo-timings/ in the source-checks job, scripts/tests/toolchain-wiring/run-tests.sh, scripts/tests/pre-commit-merge/run-tests.sh, scripts/tests/rust-toolchain-action/run-tests.sh, scripts/tests/cargo-fetch-action/run-tests.sh, scripts/tests/pre-commit-clippy-scope/run-tests.sh, scripts/tests/xcframework-cwd/run-tests.sh and scripts/tests/workflow-compile-steps/run-tests.sh in the toolchain-wiring-cases job, scripts/tests/fix-round-check/run-tests.sh in the fix-round-check-selftest job, scripts/tests/agent-verdict-criterion/run-tests.sh in the docs-checks job, scripts/tests/examples-compile/run-tests.sh in the rust-clippy job, scripts/tests/examples-typecheck/run-tests.sh in the examples-typecheck job, scripts/tests/deleted-primitives/run-tests.sh in the source-checks job, scripts/tests/standalone-crates/run-tests.sh in the standalone-crates job, scripts/tests/deny-bans/run-tests.sh in the rust-deny job, scripts/tests/ci-gate/run-tests.sh in the docs-checks and ci-workflow-selftest jobs, scripts/tests/signing-guard/run-tests.sh, scripts/tests/publish-swift-package/run-tests.sh, scripts/tests/prune-superseded-caches/run-tests.sh, scripts/tests/ci-retry-hung-jobs/run-tests.sh, scripts/tests/native-c-lock-change/run-tests.sh, scripts/tests/ci-await-artifact/run-tests.sh, scripts/tests/ci-tested-commit/run-tests.sh, scripts/tests/ci-crate-snapshot/run-tests.sh, scripts/tests/ci-prose-tests/run-tests.sh, scripts/tests/ci-parallel/run-tests.sh, scripts/tests/ci-date-by-content/run-tests.sh, scripts/tests/ci-rustdoc-half/run-tests.sh and scripts/assert-no-dynamic-libcrypto.sh --self-test in the ci-workflow-selftest job. Thirteen more programs under this directory run in a job of .github/workflows/ci.yml and are neither a gate nor a suite: scripts/generate-uniffi-kotlin.sh, which the uniffi-cdylib-linux job starts to generate the Kotlin bindings of artifact uniffi-kotlin-linux, scripts/uniffi-bindgen.sh, which the uniffi-cdylib-android job starts to generate the Kotlin bindings from its Android cdylib and which scripts/tests/ci-gate/run-tests.sh tests, scripts/macos-python-module.sh, which the pyo3-module-macos job starts to compile the Python module's library for a Mac and the bridge-parity-swift job to link it there, scripts/ci-boot-emulator.sh, which the kotlin-android-instrumented job starts to boot the emulator once its packages are installed, scripts/ci-aggregate-result.py, which the ci job starts to judge every other job's result and which scripts/tests/ci-gate/run-tests.sh tests, scripts/ci-retry-hung-jobs.py, which the ci job starts to run a hung merge-queue run again and which scripts/tests/ci-retry-hung-jobs/run-tests.sh tests, scripts/native-c-lock-change.py, which the changes job starts to set its native-c output and which scripts/tests/native-c-lock-change/run-tests.sh tests, scripts/ci-await-artifact.py, which the Swift, Kotlin, bridge-parity, python-test, typescript-check and typescript-wasm-check jobs start to wait for another job's artifact and which scripts/tests/ci-await-artifact/run-tests.sh tests, scripts/ci-date-by-content.py, which the swift-build-test and bridge-parity-swift jobs start to date their Swift sources and which scripts/tests/ci-date-by-content/run-tests.sh tests, scripts/ci-parallel.py, which the docs-checks job starts its checks through and which scripts/tests/ci-parallel/run-tests.sh tests, scripts/ci-prose-tests.py, which the docs-checks job starts to run the tests that read prose from programs main compiled and which scripts/tests/ci-prose-tests/run-tests.sh tests, scripts/ci-tested-commit.py, which the changes job starts to find the commit a pull request's own green run tested and which scripts/tests/ci-tested-commit/run-tests.sh tests, and scripts/ci-crate-snapshot.py, which the changes job and the jobs that restore a crate snapshot start and which scripts/tests/ci-crate-snapshot/run-tests.sh tests. Running a gate below against this repository's own files is not running that gate's fixture suite, which is the program that proves the gate still rejects what it exists to reject"
)

if [[ $changed_rc -eq 0 ]]; then
    for lane in "${UNRUN_LANES[@]}"; do
        lane_prefix=${lane%%|*}
        lane_tools=${lane#*|}
        lane_count=0
        while IFS= read -r f; do
            [[ -n $f ]] || continue
            [[ $f == "$lane_prefix"* ]] && lane_count=$((lane_count + 1))
        done <<< "$CHANGED"
        [[ $lane_count -eq 0 ]] && continue
        NOTES+=("$lane_count file(s) under $lane_prefix: this run started none of $lane_tools")
    done
fi

if [[ $uncommitted_count -gt 0 ]]; then
    NOTES+=("the $uncommitted_count uncommitted path(s) in this working tree, for one gate: scripts/check-cross-layer.sh decides from git diff <merge base with origin/main>...HEAD, which holds no uncommitted edit, so its pass read the committed half alone. Commit those paths and run this script again to have that gate read them")
fi

# ── The steps ────────────────────────────────────────────────────────────────────────
FAILED=0
declare -a RAN=("toolchain ok $((toolchain_t1 - toolchain_t0))s")
declare -a SKIPPED=()

run_step() {
    local label=$1
    shift
    local t0 t1
    t0=$(date +%s)
    printf '\n── %s: %s\n' "$label" "$*"
    if "$@"; then
        t1=$(date +%s)
        RAN+=("$label ok $((t1 - t0))s")
    else
        t1=$(date +%s)
        RAN+=("$label FAILED $((t1 - t0))s")
        FAILED=1
    fi
}

# Step 2 — compile.
#
# The feature list is the one the `rust-clippy` job of `.github/workflows/ci.yml` names,
# narrowed to the packages this run selects. Cargo rejects `--features <pkg>/<feat>` for a
# package outside the selected set, so passing the whole CI list against one crate fails
# before it compiles anything.
CI_FEATURES=(
    scp-core/testing
    scp-runtime/testing
    scp-runtime/saga-witness-test-mint
    scp-runtime-types/testing
    scp-runtime-core/testing
    scp-runtime-core/saga-witness-test-mint
    scp-runtime-broadcast/testing
    scp-runtime-economy/testing
    scp-runtime-governance/testing
    scp-runtime-lifecycle/testing
    scp-runtime-lifecycle-control/testing
    scp-runtime-messaging/testing
    scp-runtime-outlets/testing
    scp-runtime-push/testing
    scp-runtime-queries/testing
    scp-runtime-saga/testing
    scp-runtime-standing/testing
    scp-runtime-trust-recovery/testing
    scp-runtime-ttl-close/testing
    scp-ffi/testing
    scp-ffi/outlet-capability-test-grant
    scp-ffi-napi/testing
    scp-ffi-napi/outlet-capability-test-grant
    scp-ffi-uniffi/testing
    scp-ffi-uniffi/outlet-capability-test-grant
)

# ── The features a sibling manifest activates on a selected package ──────────────────
#
# `cargo clippy --workspace --all-targets`, the command the `rust-clippy` job of
# `.github/workflows/ci.yml` runs, resolves one feature set across every member, so a
# non-default feature that ANY member's dependency declaration requests is on for that
# dependency. `cargo check -p <crate> --all-targets` resolves that crate and its own
# dependencies alone, so none of those sibling requests reaches it, and every module the
# feature gates compiles in CI and nowhere in this run.
#
# Measured against this workspace on 2026-09-14: `crates/scp-platform/src/lib.rs` gates
# seven modules on `apple`, `encrypting`, `file`, `filesystem`, `sqlite` and `sync`, its
# manifest declares no `default` key at all, and `crates/scp-ffi/Cargo.toml`,
# `crates/scp-node/Cargo.toml`, `crates/scp-ffi/napi/Cargo.toml` and
# `crates/scp-ffi/uniffi/Cargo.toml` each request a subset of those features. An earlier
# revision selected features from a hand-written list of the `--features` strings CI's
# commands name literally, which admitted none of them: an edit to
# `crates/scp-platform/src/sqlite.rs` produced `cargo check -p scp-platform --all-targets`
# with no feature at all, rustc read zero lines of the edited file, and the run printed
# `compile ok`. Seven packages took that shape — scp-platform, scp-transport, scp-core,
# scp-node, scp-dht, scp-identity and scp-ffi-common.
#
# WHICH DECLARATIONS COUNT, and why each restriction. The helper below unions the
# `features` array of every dependency declaration of every workspace member that names a
# selected package and that is neither optional nor target-specific. An optional
# declaration contributes nothing until the feature that enables it is on, and a
# target-specific one contributes nothing on a platform the build is not for, so counting
# either would activate a feature the workspace command leaves off and report a failure
# the merge gate never asks about. This workspace holds no target-specific declaration of
# a member today, and the restriction is written for the one added tomorrow.
#
# Dev-dependency declarations DO count: `--all-targets` builds every test target, and
# cargo's v2 resolver unifies a dev-dependency's features with a normal dependency's for
# the build that compiles those targets.
#
# WHEN THIS CANNOT BE READ. The `cargo metadata` call above carries a 60-second bound, and
# the interpreter below may be absent. Either way this run compiles a narrower feature set
# than CI, so it records a NOT CHECKED line naming that rather than passing silently.
SIBLING_FEATURE_READER=$(cat <<'PYEOF'
import json
import sys

try:
    meta = json.load(sys.stdin)
except Exception:
    sys.exit(1)
packages = meta.get("packages")
if not packages:
    sys.exit(1)
selected = set(sys.argv[1:])
found = {}
for package in packages:
    for dep in package.get("dependencies", []):
        name = dep.get("name")
        if name not in selected:
            continue
        if dep.get("optional") or dep.get("target"):
            continue
        for feature in dep.get("features", []):
            found.setdefault(name, set()).add(feature)
for name in sorted(found):
    for feature in sorted(found[name]):
        print("%s/%s" % (name, feature))
PYEOF
)

# Packages a cargo command in `.github/workflows/ci.yml` compiles under a feature that
# neither the workspace command nor a sibling manifest activates.
#
# THE CRITERION for this list: no `default` entry of the package's manifest activates the
# feature, no workspace member's dependency declaration requests it — which is the set the
# helper above computes — and a cargo command in that workflow names it. The `rust-clippy`
# job records what the gap costs, on the command this list's first entry mirrors: the
# optional transports "rotted undetected for months (the quic feature stopped compiling)".
#
# Each entry runs as its own `cargo check`, the way CI runs each as its own command. One
# invocation carrying every feature would resolve a feature unification no CI command
# resolves, so a failure it reported would answer a question the merge gate never asks.
#
# `server` is absent from this list although three CI commands name it: `default =
# ["server"]` in the manifest of each of scp-ffi, scp-ffi-napi and scp-ffi-uniffi, so the
# `cargo check` above already compiles every module that feature gates.
#
# Four CI lint and test commands compile the `cloud-blobs` features of scp-node and
# scp-relay, one package per command. The `rust-clippy` job lints each package over every
# target, and the `rust-test-optional-features` job builds only each package's
# backend-selection test target under the same features; both jobs add `testing` for
# scp-node. One `--all-targets` entry per package therefore compiles every target either
# job builds. Those commands and this list keep the two packages apart because cargo
# unifies scp-transport's features across every package one invocation builds: a joint
# command compiles the PostgreSQL and S3 backends into one package through the other
# package's `cloud-blobs`, and so hides that package's own mis-wired `cloud-blobs`. The `cargo test --doc` command of the
# `rust-doctest` job, the `cargo doc` command of the `rust-doc` job, and the `cargo doc`
# command of `.github/workflows/docs.yml` turn on
# `scp-node/cloud-blobs` and `scp-relay/cloud-blobs` together on purpose: rustdoc needs
# only `postgres_blob.rs` and `s3_blob.rs` compiled, and either package's feature
# compiles them. No entry here mirrors those three commands.
EXTRA_FEATURE_CHECKS=(
    "scp-transport|quic,http3,udp,coap"
    "scp-transport|combined,local-cache"
    "scp-testing|sqlite"
    "scp-transport|sqlite-blob,redb-blob,postgres-blob,s3-blob,startup"
    "scp-node|cloud-blobs,testing"
    "scp-relay|cloud-blobs"
)

# The packages the `wasm-protocol` job of `.github/workflows/ci.yml` compiles for
# `wasm32-unknown-unknown`, copied from the one `cargo check` that job runs. An edit to
# any of them can use an API that target does not carry — a thread, a file handle, a
# `std::time::SystemTime::now` — which the native `cargo check` above accepts and that job
# rejects. This script starts no wasm compile, for the reason item 6 of the DOES-NOT-RUN
# list gives, so a run that selects one of these names it in a NOT CHECKED line instead.
WASM_TARGET_CRATES=(
    scp-alloc
    scp-clock
    scp-crypto
    scp-did
    scp-kel
    scp-protocol
    scp-participant
    scp-relay-client
    scp-mls
    scp-client
    scp-event-log
    scp-client-wasm
)

crate_list="none"
[[ ${#CRATES[@]} -gt 0 ]] && crate_list=$(IFS=' '; printf '%s' "${CRATES[*]}")

if [[ ${#CRATES[@]} -eq 0 ]]; then
    # A branch that changed one of WORKSPACE_WIDE_INPUTS and no file under a crate
    # directory fails here rather than recording a skip. `cargo check -p` takes a package
    # name, this run has none to pass, and every member compiles against
    # each of those four files, so the only command that covers the change is the
    # workspace one this script refuses to start. Exit 1 says that the script reached no
    # verdict; exit 0 with a skip line would say that the change needed no compile.
    if [[ -n $wide_list ]]; then
        printf '\nfix-round-check: this branch changed %s, which every workspace member compiles against, and changed no file inside a workspace crate. `cargo check -p` needs a package name and this run derived none, so this script compiled zero lines of a change that recompiles every member and it reports no compile verdict. Run `cargo check --workspace --all-targets` yourself, and read the rust-clippy job of .github/workflows/ci.yml on the pushed head.\n' "$wide_list" >&2
        RAN+=("compile FAILED 0s")
        FAILED=1
    else
        SKIPPED+=("compile: this branch changed no file inside a workspace crate, and naming none left nothing to check")
    fi
else
    declare -a PKG_ARGS=()
    for c in "${CRATES[@]}"; do PKG_ARGS+=(-p "$c"); done

    declare -a SELECTED_FEATURES=()
    for f in "${CI_FEATURES[@]}"; do
        pkg=${f%%/*}
        for c in "${CRATES[@]}"; do
            if [[ $c == "$pkg" ]]; then
                SELECTED_FEATURES+=("$f")
                break
            fi
        done
    done

    # The sibling half of the feature set, appended to the command-line half above. A
    # feature both halves name is added once, because a reader compares this command
    # against the workflow's and a repeated name reads as a second activation.
    sibling_rc=0
    sibling_out=""
    if [[ $metadata_rc -ne 0 ]]; then
        sibling_rc=1
    else
        sibling_out=$(printf '%s' "$metadata" | "$PYTHON" -c "$SIBLING_FEATURE_READER" "${CRATES[@]}" 2>/dev/null) || sibling_rc=$?
    fi
    if [[ $sibling_rc -eq 0 ]]; then
        while IFS= read -r f; do
            [[ -n $f ]] || continue
            seen=0
            for s in ${SELECTED_FEATURES[@]+"${SELECTED_FEATURES[@]}"}; do
                [[ $s == "$f" ]] && seen=1 && break
            done
            [[ $seen -eq 0 ]] && SELECTED_FEATURES+=("$f")
        done <<< "$sibling_out"
    elif [[ $metadata_rc -ne 0 ]]; then
        NOTES+=("the features a sibling manifest activates on $crate_list: the cargo metadata call this script makes did not answer, for the reason the target-directory clause of the summary above gives, so this run read no dependency declaration and compiled the packages above under their own default features and the CI command line alone. The rust-clippy job of .github/workflows/ci.yml resolves one feature set across every member, so every module gated on a feature another member requests compiled nowhere in this run")
    else
        NOTES+=("the features a sibling manifest activates on $crate_list: $PYTHON could not read the dependency declarations out of cargo metadata's output, so this run compiled the packages above under their own default features and the CI command line alone. The rust-clippy job of .github/workflows/ci.yml resolves one feature set across every member, so every module gated on a feature another member requests compiled nowhere in this run")
    fi

    if [[ ${#SELECTED_FEATURES[@]} -gt 0 ]]; then
        feature_arg=$(IFS=,; printf '%s' "${SELECTED_FEATURES[*]}")
        run_step compile cargo check "${PKG_ARGS[@]}" --all-targets --features "$feature_arg"
    else
        run_step compile cargo check "${PKG_ARGS[@]}" --all-targets
    fi

    for entry in "${EXTRA_FEATURE_CHECKS[@]}"; do
        extra_pkg=${entry%%|*}
        extra_features=${entry#*|}
        for c in "${CRATES[@]}"; do
            [[ $c == "$extra_pkg" ]] || continue
            run_step "compile($extra_pkg:$extra_features)" \
                cargo check -p "$extra_pkg" --all-targets --features "$extra_features"
            break
        done
    done

    NOTES+=("the reverse dependencies of $crate_list: cargo check -p compiles the packages it names and none of their dependents, so a changed public signature compiles here and fails to compile its dependents in the rust-clippy job of .github/workflows/ci.yml")
    # scripts/check-examples-compile.sh makes two assertions, and each gets its own line
    # when it reads a package this run compiled; assertion 1's source scan gets a third.
    # Assertion 2 runs `cargo package --list` on every workspace package, whether or not
    # it has an example target, so its line names every package compiled. Assertion 1
    # lints each `example` target, which compiles against the owning package's normal,
    # build and dev dependencies and, below those, only normal and build dependencies,
    # because cargo builds a dev-dependency for the package that declares it alone. The
    # gate passes no `--no-deps`, so clippy lints every workspace library in that walk as
    # well as the example, and the line names each changed package that walk reaches.
    # When cargo metadata cannot be read, it names every package compiled.
    NOTES+=("scripts/check-examples-compile.sh assertion 2 over $crate_list: that gate runs cargo package --list -p on every workspace package, whether or not it has an example target, and fails when that command fails, as it does on a readme key naming a missing file, or when the package publishes an examples/NAME.rs or examples/NAME/main.rs file that no example target compiles, as autoexamples = false or a redirected path key leaves; the compile above never packages a crate, so either failure passes here and fails that gate in the rust-clippy job of .github/workflows/ci.yml")
    example_rc=0
    example_list=""
    if [[ $metadata_rc -ne 0 ]]; then
        example_rc=1
    else
        example_list=$(printf '%s' "$metadata" | "$PYTHON" -c '
import json, sys
selected = set(sys.argv[1:])
pkgs = json.load(sys.stdin)["packages"]
deps = {p["name"]: [(d["name"], d.get("kind")) for d in p.get("dependencies", [])]
    for p in pkgs}
reached = {p["name"] for p in pkgs
    if any("example" in t.get("kind", []) for t in p.get("targets", []))}
owners = set(reached)
todo = [d for o in reached for d, _ in deps[o] if d in deps]
while todo:
    n = todo.pop()
    if n in reached:
        continue
    reached.add(n)
    todo.extend(d for d, k in deps[n] if k != "dev" and d in deps)
print(" ".join(sorted(selected & reached)))
print(" ".join(sorted(selected & owners)))
' "${CRATES[@]}" 2>/dev/null) || example_rc=$?
    fi
    # The gate's source scan reads each example target's source file and every .rs file
    # under a package's examples/ directory, and it scans that directory in every workspace
    # package, including one with no example target, so its line names each package this
    # run compiled that owns an example target or holds an examples/ directory.
    scan_list=""
    if [[ $example_rc -ne 0 ]]; then
        example_list="$crate_list (this run could not read their targets out of cargo metadata, so some of them may have no example target)"
        scan_list="$crate_list (this run could not read their targets out of cargo metadata, so some of them may have no example target and no examples/ directory)"
    else
        example_owners=$(printf '%s\n' "$example_list" | sed -n 2p)
        example_list=$(printf '%s\n' "$example_list" | sed -n 1p)
        example_list=${example_list// /, }
        for c in "${CRATES[@]}"; do
            scan_dir=""
            for i in "${!MANIFEST_NAMES[@]}"; do
                [[ ${MANIFEST_NAMES[$i]} == "$c" ]] && scan_dir=${MANIFEST_DIRS[$i]}
            done
            if [[ " $example_owners " == *" $c "* || ( -n $scan_dir && -d $scan_dir/examples ) ]]; then
                scan_list+="${scan_list:+, }$c"
            fi
        done
    fi
    if [[ -n $example_list ]]; then
        NOTES+=("scripts/check-examples-compile.sh assertion 1 over the example targets that compile $example_list: the compile above runs cargo check, which reports no clippy lint, while that gate runs cargo clippy -- -D warnings on each example alone and without --no-deps, so it lints the example and every workspace library that example compiles, in that one package's dev-target feature set and without the --features list the compile above passed; an example with a clippy warning, an example that names an item behind a feature the compile above turned on, and a library with a clippy warning that only that narrower feature set raises, such as an import left unused when a feature is off, each pass here and fail that gate in the rust-clippy job of .github/workflows/ci.yml")
    fi
    if [[ -n $scan_list ]]; then
        NOTES+=("scripts/check-examples-compile.sh assertion 1 source scan over $scan_list: that gate reads each example target's source file and every .rs file under the package's examples/ directory, symbolic links followed, in every workspace package whether or not it has an example target, and fails on code it cannot show compiles on the Linux runner of the rust-clippy job, and scripts/check-examples-compile.sh is the one statement of the rules that scan applies; the compile above reads none of those files this way, so a file holding such code passes here and fails that gate in the rust-clippy job of .github/workflows/ci.yml")
    fi

    declare -a SELECTED_WASM=()
    for c in "${CRATES[@]}"; do
        for w in "${WASM_TARGET_CRATES[@]}"; do
            [[ $c == "$w" ]] && SELECTED_WASM+=("$c")
        done
    done
    if [[ ${#SELECTED_WASM[@]} -gt 0 ]]; then
        wasm_list=$(IFS=' '; printf '%s' "${SELECTED_WASM[*]}")
        NOTES+=("$wasm_list against wasm32-unknown-unknown: the compile above ran on this machine's host target alone, and the wasm-protocol job of .github/workflows/ci.yml compiles these packages for wasm32-unknown-unknown, which rejects a host-only API that compile accepted")
    fi
    if [[ -n $wide_list ]]; then
        NOTES+=("$wide_list: every workspace member compiles against these files, and this run compiled $crate_list alone")
    fi
fi

# Step 3 — format.
#
# This is the command the `rust-fmt` job of `.github/workflows/ci.yml` runs, unnarrowed.
# Scoping it to the crates this run selects would save nothing a reader could measure and
# would leave a changed Rust file outside those crates unformatted until CI reported it:
# measured on 2026-09-13, `cargo fmt --all -- --check` over the whole workspace took 2.83
# seconds against 0.59 seconds for one crate. `cargo fmt` runs rustfmt over the sources the
# manifests name and compiles nothing, so the whole-workspace form costs 2.83 seconds
# whether or not this run selects a crate, which is why it sits outside the block above.
run_step format cargo fmt --all -- --check

# Step 4 — the enforcement gates that execute no program cargo built.
#
# THE CRITERION for this list: running the script compiles nothing, links nothing, runs no
# program cargo produced, and takes no lock on the shared target directory, so its whole
# cost is reading repository files and, for the gates named below, resolving dependency
# graphs. Every gate that compiles or links belongs to CI, which runs it on the pushed head.
#
# WHAT THIS LIST HOLDS, against the repository: every `scripts/check-*` file but the ones
# GATES_NOT_RUN below names, each with the reason it is absent. The loop below globs
# `scripts/check-*` off the disk and fails the run on any file neither array names, so a
# gate this repository gains and this list does not reports itself instead of going
# unnoticed.
#
# GATES THAT START CARGO STAY IN THE LIST. `scripts/check-shipped-feature-graph.sh`,
# `scripts/check-protocol-deps.sh` and `scripts/check-vendored-openssl-scope.sh` run
# `cargo tree` resolutions, and `cargo tree` compiles nothing and takes no build lock: a
# 2026-09-13 run measured the first two at 12.9 seconds and 391 ms while another worktree
# held that lock. `scripts/check-wiping-allocator.sh` runs one `cargo metadata
# --no-deps`, which resolves no dependency and compiles nothing.
# `scripts/check-test-shard-features.py` runs one `cargo metadata --no-deps` and five
# `cargo tree` resolutions, one canonical and one per rust-test shard.
# `scripts/check-vendored-openssl-scope.sh` reads every version from the root Cargo.lock
# (its header's "Locks" paragraph says how), and can still reach crates.io to download
# the packages that lock pins, so the network can slow that gate or fail it, never change
# the versions it resolves.
#
# Measured on 2026-09-13, one run each, in the order below: 47 seconds for the 28 this
# list held that day. `scripts/check-workflow-compile-steps.py` joined it afterwards: the
# `toolchain-wiring-cases` job of `.github/workflows/ci.yml` runs it, beside the
# fixture suite of `scripts/check-toolchain-wiring.sh`, which this list already held, and it reads every
# workflow file with PyYAML while starting no subprocess. It rejected this script's own CI
# job once, for a `Swatinem/rust-cache` step that named no cache group.
# `scripts/check-doc-includes.py` joined after that: the `docs-checks` job of
# `.github/workflows/ci.yml` runs it, and it reads only `.docs/` with the standard library.
# `scripts/check-vendored-openssl-scope.sh` joined with the `vendored-openssl-scope` job,
# under the cargo exception above. `scripts/check-examples-typecheck.sh` joined with the
# `examples-typecheck` job: it runs mypy and the TypeScript compiler over the Python and
# TypeScript sites under `docs/examples/`, `scaffolds/` and `templates/`, compiles no
# crate, and needs `bun install` run in `bindings/typescript` first.
# `scripts/check-test-vectors-p256.py` joined in the `docs-checks` job: it runs
# `scripts/gen-test-vectors-p256.py` with the standard library (and `cryptography` when
# it imports) and reads spec 25 and two Rust test files.
# `scripts/check-bridge-block-on.py` joined beside `scripts/check-block-in-place.py`, in
# the same job of `.github/workflows/ci.yml`, which runs it with no argument as this loop
# does: it reads the bridge crates' Rust sources and imports that gate's tree-sitter scanner.
# `scripts/check-publish-graph.py` joined with the `protocol-deps` job, under the cargo
# exception above: it runs one `cargo metadata --no-deps --offline`, which resolves no
# dependency, compiles nothing and reaches no network, and reads
# `.github/workflows/release.yml` for the order of its `cargo publish` steps.
GATES=(
    scripts/check-agent-verdict-criterion.sh
    scripts/check-block-in-place.py
    scripts/check-bridge-block-on.py
    scripts/check-bridge-instance-lifecycle.py
    scripts/check-bridge-symmetry.sh
    scripts/check-call-invariants.py
    scripts/check-construction-pattern.py
    scripts/check-cross-layer.sh
    scripts/check-deleted-primitives.sh
    scripts/check-doc-citations.py
    scripts/check-doc-includes.py
    scripts/check-error-codes.sh
    scripts/check-examples-typecheck.sh
    scripts/check-handle-affinity.sh
    scripts/check-handler-no-panic.sh
    scripts/check-no-bridge-globals.sh
    scripts/check-no-fallback-registry.sh
    scripts/check-no-kotlin-mutable-globals.sh
    scripts/check-no-mutable-globals.sh
    scripts/check-no-mutable-module-globals.py
    scripts/check-no-panic-abort.sh
    scripts/check-no-shim-reexports.sh
    scripts/check-no-ts-mutable-globals.sh
    scripts/check-noop-spelling.sh
    scripts/check-protocol-deps.sh
    scripts/check-protocol-sync.py
    scripts/check-publish-graph.py
    scripts/check-pyi-generated.sh
    scripts/check-python-falsy-optionals.py
    scripts/check-runtime-clippy-config.sh
    scripts/check-saga-gating-granularity.sh
    scripts/check-sdk-coverage.py
    scripts/check-shipped-feature-graph.sh
    scripts/check-test-shard-features.py
    scripts/check-test-vectors-p256.py
    scripts/check-toolchain-wiring.sh
    scripts/check-vendor-copy.py
    scripts/check-vendored-openssl-scope.sh
    scripts/check-wiping-allocator.sh
    scripts/check-workflow-compile-steps.py
)

# The `scripts/check-*` files this run deliberately does not execute, each with the reason
# it is absent.
#
# WHY THIS ARRAY EXISTS RATHER THAN THE PROSE ALONE. GATES above is written by hand, and a
# hand-written list of a directory's contents goes stale the first time someone adds a file
# to that directory. The loop below reads `scripts/check-*` off the disk and rejects any
# entry that neither array names, so a gate added to this repository and not to this list
# fails the next fix round with the path it has to be added to, rather than being absent
# from a run that reports `gates N/N passed` and reads as a complete enforcement set. The
# count in that summary line comes from GATES, so nothing inside it can report this gap.
GATES_NOT_RUN=(
    # The toolchain precondition this script runs before any cargo command, above.
    scripts/check-resolved-rustc.sh
    # Runs `cargo clippy` over every example target in the workspace, one target at a
    # time, and `cargo package --list` over every workspace package, so it compiles and
    # takes the shared target directory's build lock, which the criterion above GATES
    # excludes. The rust-clippy job of .github/workflows/ci.yml runs it on the pushed head.
    scripts/check-examples-compile.sh
    # Runs a cargo build twice and compiles every workspace unit a stale build script
    # leaves dirty, so it takes the shared target directory's build lock, which the
    # criterion above GATES excludes. The rust-build-pyo3-production,
    # rust-shipped-napi-addon and rust-build-uniffi-library jobs of
    # .github/workflows/ci.yml run it on the builds they already compile.
    scripts/check-build-script-rerun.py
    # Runs `cargo clippy` and `cargo test` over every standalone crate under templates/
    # and scaffolds/, each a separate workspace whose dependency graph reaches scp-node, so
    # it compiles, which the criterion above GATES excludes. The standalone-crates job of
    # .github/workflows/ci.yml runs it with its fixture suite.
    scripts/check-standalone-crates.sh
    # Loads the native extension of each Python wheel it is given, so it needs a wheel
    # that maturin built, which compiles and which the criterion above GATES excludes.
    # The native-c-manylinux-aarch64 job of .github/workflows/ci.yml and the
    # python-wheels-linux job of .github/workflows/build-matrix.yml run it inside the
    # manylinux_2_28 image on each wheel they build.
    scripts/check-wheel-loads.py
    # Runs scp-protocol's release_pointer test with `cargo test`, so it compiles,
    # which the criterion above GATES excludes. The conformance job of
    # .github/workflows/release.yml runs it over the build's NODE_LIST_POINTER.
    scripts/check-release-pointer.sh
)

# Every GATES_NOT_RUN entry but `scripts/check-resolved-rustc.sh`, which the toolchain
# precondition above starts, is a gate this run never starts, so a branch that edits one
# gets a line saying the edited gate went unrun over this repository. The loop reads the
# array rather than naming a path, so an entry added to it later gets the line without an
# edit here; `scripts/tests/fix-round-check/run-tests.sh` case 22c adds one to a fixture
# copy of this script and holds it to that line. The fixture suite the scripts/ lane names
# runs `scripts/check-examples-compile.sh` over throwaway workspaces, never over this one.
if [[ $changed_rc -eq 0 ]]; then
    while IFS= read -r f; do
        for g in "${GATES_NOT_RUN[@]}"; do
            [[ $f == "$g" && $g != scripts/check-resolved-rustc.sh ]] || continue
            case $g in
                scripts/check-examples-compile.sh)
                    why="because it compiles and GATES_NOT_RUN lists it, so an edit that makes it reject a shipped crate's examples or published files passes here and fails the rust-clippy job of .github/workflows/ci.yml, which runs it over every workspace package" ;;
                *)
                    why="because GATES_NOT_RUN lists it, so an edit that makes it fail passes here and fails whichever job of .github/workflows/ starts it" ;;
            esac
            NOTES+=("$g over this repository's workspace: this branch changed that gate, and this run never starts it, $why")
        done
    done <<< "$CHANGED"
fi

# `scripts/check-workflow-compile-steps.py` imports PyYAML, which the standard library does
# not carry, so an interpreter without it fails that gate for a missing library rather than
# for a workflow defect. The run still counts the failure, because a gate that did not
# execute proved nothing; this line names the cause so a reader installs the library
# instead of reading a traceback as an enforcement violation.
if ! "$PYTHON" -c 'import yaml' >/dev/null 2>&1; then
    printf 'fix-round-check: %s cannot import yaml, which scripts/check-workflow-compile-steps.py parses every workflow file with, so that gate fails below for the missing library. Install it with: pip install --require-hashes -r .github/requirements/pyyaml.txt\n' "$PYTHON" >&2
fi
# `scripts/check-shipped-feature-graph.sh` runs python3.12 itself, whatever $PYTHON
# resolved to, and imports `tomllib` under it; `scripts/check-vendored-openssl-scope.sh`
# reads its wheel entry from that gate's `--print-wheel-entries` and compares Cargo.lock
# files with `tomllib` under python3.12 itself. This line names that
# cause when the interpreter is absent or lacks the module, for the same reason as the
# line above.
if ! python3.12 -P -c 'import tomllib' >/dev/null 2>&1; then
    printf 'fix-round-check: python3.12 is not on PATH or cannot import tomllib, which scripts/check-shipped-feature-graph.sh reads the [tool.maturin] table of each pyproject.toml with and scripts/check-vendored-openssl-scope.sh reads the wheel entry through, so both gates fail below for the missing interpreter. Install Python 3.12 (.mise.toml names it).\n' >&2
fi

gates_t0=$(date +%s)
gate_failures=0
gate_ran=0

# The closure check for the two arrays above, run before the gates themselves so its
# failure reaches the same count and the same exit code. An unclassified `scripts/check-*`
# file is a gate this run did not start and did not name, which is the one failure the
# gate count cannot express.
# scripts/tests/fix-round-check/run-tests.sh sets FIX_ROUND_CHECK_GATE_PART=K/N to run every
# Nth gate from the Kth, so that CI spreads the gates over N runners. The summary names the
# part, because the other gates did not run.
part_gates=("${GATES[@]}")
part_note=""
if [[ -n ${FIX_ROUND_CHECK_GATE_PART:-} ]]; then
    if [[ ! $FIX_ROUND_CHECK_GATE_PART =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] ||
        ((BASH_REMATCH[1] > BASH_REMATCH[2] || BASH_REMATCH[2] > ${#GATES[@]})); then
        printf 'fix-round-check: FIX_ROUND_CHECK_GATE_PART is %s, and it takes K/N with K from 1 to N and N at most %d.\n' "$FIX_ROUND_CHECK_GATE_PART" "${#GATES[@]}" >&2
        exit 2
    fi
    part_gates=()
    for index in "${!GATES[@]}"; do
        ((index % BASH_REMATCH[2] == BASH_REMATCH[1] - 1)) && part_gates+=("${GATES[index]}")
    done
    part_note=" of part $FIX_ROUND_CHECK_GATE_PART"
fi

for f in scripts/check-*; do
    [[ -f $f ]] || continue
    classified=0
    for g in "${GATES[@]}" "${GATES_NOT_RUN[@]}"; do
        [[ $g == "$f" ]] && classified=1 && break
    done
    [[ $classified -eq 1 ]] && continue
    printf '  UNCLASSIFIED %s — this repository holds an enforcement gate that the GATES array of scripts/fix-round-check.sh does not run and its GATES_NOT_RUN array does not excuse, so this run neither started it nor named it. Add the path to one of those two arrays.\n' "$f" >&2
    gate_failures=$((gate_failures + 1))
done

printf '\n── gates: %d enforcement scripts that compile nothing and take no build lock\n' "${#part_gates[@]}"

# Run one gate and leave its output and exit code in $GATE_OUT, under the gate's own path.
#
# Each gate carries a 300-second bound for the same reason the metadata call above
# carries a 60-second one: the gates that start `cargo tree` pass no `--offline`, and
# a cargo command on this machine can sit in a queue for half an hour. A gate that
# does not finish proved nothing, so the run reports that rather than waiting. The
# bound is 300 seconds rather than 60 because the slowest gate measured on 2026-09-13
# took 12.9 seconds and the whole set took 47.
run_gate() {
    local g=$1 runner
    case $g in
        *.py) runner=$PYTHON ;;
        *) runner=bash ;;
    esac
    mkdir -p "$GATE_OUT/$(dirname "$g")"
    "$TIMEOUT" 300 "$runner" "$g" > "$GATE_OUT/$g.out" 2>&1
    printf '%s' "$?" > "$GATE_OUT/$g.rc"
}
export -f run_gate
GATE_OUT=$(mktemp -d)
export GATE_OUT PYTHON TIMEOUT
trap 'rm -rf "$GATE_OUT"' EXIT

# Every gate reads the tree and writes nothing in it, so the gates run at once, one per
# processor. The loop after this one reports them in the order GATES lists them.
present_gates=()
for g in "${part_gates[@]}"; do
    [[ -f $g ]] && present_gates+=("$g")
done
if [[ ${#present_gates[@]} -gt 0 ]]; then
    # The single quotes hand `$1` to the inner bash.
    # shellcheck disable=SC2016
    printf '%s\n' "${present_gates[@]}" |
        xargs -n 1 -P "$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 4)" bash -c 'run_gate "$1"' run_gate
fi

for g in "${part_gates[@]}"; do
    if [[ ! -f $g ]]; then
        printf '  MISSING %s — this list names a gate the repository does not hold.\n' "$g" >&2
        gate_failures=$((gate_failures + 1))
        continue
    fi
    # A gate that left no exit code, because its process died before writing one, fails.
    out=$(cat "$GATE_OUT/$g.out" 2>/dev/null)
    gate_rc=$(cat "$GATE_OUT/$g.rc" 2>/dev/null) || gate_rc=1
    [[ $gate_rc =~ ^[0-9]+$ ]] || gate_rc=1
    if [[ $gate_rc -eq 0 ]]; then
        gate_ran=$((gate_ran + 1))
    elif [[ $gate_rc -eq 124 ]]; then
        gate_failures=$((gate_failures + 1))
        printf '  TIMED OUT after 300s %s — it did not finish, so this run proved nothing about it.\n' "$g" >&2
    else
        gate_failures=$((gate_failures + 1))
        printf '  FAILED %s\n' "$g" >&2
        printf '%s\n' "$out" >&2
    fi
done
gates_t1=$(date +%s)
if [[ $gate_failures -gt 0 ]]; then
    FAILED=1
    RAN+=("gates ${gate_ran}/${#part_gates[@]}$part_note passed, $gate_failures FAILED $((gates_t1 - gates_t0))s")
else
    RAN+=("gates ${gate_ran}/${#part_gates[@]}$part_note passed $((gates_t1 - gates_t0))s")
fi

# ── The summary ──────────────────────────────────────────────────────────────────────
# `crate_list` is set above the compile step, because the summary line below and these
# NOT CHECKED lines name it: the sibling-feature line, the reverse-dependency line, the
# scripts/check-examples-compile.sh assertion 2 line, the assertion 1 line and the
# source-scan line when cargo metadata could not list the example targets, and the
# workspace-wide-input line.
#
# `IFS` joins an array on its FIRST character alone, so "; " would separate on ";" and drop
# the space. The loop writes the two-character separator the summary line reads with.
ran_list=""
for r in "${RAN[@]}"; do
    [[ -n $ran_list ]] && ran_list+="; "
    ran_list+="$r"
done
# The compile step runs `cargo check`, which emits no clippy lint at all, so this line
# names clippy in every form rather than the workspace one: a reader who saw "workspace
# cargo clippy" would take a narrowed clippy to have run over the crates it edited.
#
# This line names the two commands every run skips, and it closes by pointing at the NOT
# CHECKED lines below rather than by listing the rest, because the rest depends on which
# files the branch changed. An earlier revision ended the sentence after the two commands,
# which told a fix agent editing a binding source that nothing else was left to fail.
skip_list="cargo nextest, cargo test and cargo build in every form, and cargo clippy in every form, which the rust-test and rust-clippy jobs of .github/workflows/ci.yml run on the pushed head; the NOT CHECKED lines below name what this branch's own changed files reached, and the DOES-NOT-RUN section of this script states all nine kinds, cargo doc and cargo deny and the docker build among them"
for s in ${SKIPPED[@]+"${SKIPPED[@]}"}; do skip_list+="; $s"; done

printf '\nfix-round-check: crates %s (%s); target dir %s; %s; %s; ran %s; skipped %s.\n' \
    "$crate_list" "$crate_source" "$target_dir" "$toolchain_note" "$target_note" "$ran_list" "$skip_list"

# One line per change of this branch that no step above read, printed after the summary
# because a fix agent reads the end of this output and pushes on it. Each names what went
# unread and the CI job that reads it, so the line is actionable without this file.
if [[ ${#NOTES[@]} -eq 0 ]]; then
    # The summary above points a reader at these lines, so a run that produced none says
    # so rather than leaving the reader looking for output that is absent.
    printf 'fix-round-check: NOT CHECKED — no entry: this run compiled no crate and this branch changed no file any unrun lane reads.\n'
else
    for n in "${NOTES[@]}"; do
        printf 'fix-round-check: NOT CHECKED — %s.\n' "$n"
    done
fi

exit "$FAILED"
