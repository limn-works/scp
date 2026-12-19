#!/usr/bin/env bash
# Cases for scripts/check-standalone-crates.sh.
#
# THE CRITERION: the gate exits 1 when it finds no Cargo.toml, when a discovered
# Cargo.toml is neither a workspace root nor a member a root lists, when a root fails
# `cargo check --workspace --all-targets`, or when a root's non-dev graph enables a
# `testing` feature or a NULLIFIER_CONTROL_FEATURES feature on a local crate; and it
# exits 0 otherwise. Each case builds a fixture tree in `mktemp -d`, runs the real gate
# on it with real cargo, and asserts the exit code and the OK or FAIL line that names
# the outcome, so a case cannot pass on the wrong outcome.
#
# Mutations each case catches: dropping the zero-discovery check makes `empty` exit 0;
# dropping the membership check, or treating every manifest as a root, makes
# `noworkspace` exit 0; ending the root loop at its first failure makes `secondbroken`
# miss its second FAIL line; dropping `--all-targets` makes `brokentest`
# exit 0; dropping the `testing` rule makes `testingfeature` exit 0; dropping the
# NULLIFIER_CONTROL_FEATURES read makes `deniedfeature` exit 0; dropping `no-dev` makes
# `devtesting` exit 1.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
GATE="$REPO_ROOT/scripts/check-standalone-crates.sh"
WORK="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$WORK"' EXIT
export CARGO_TARGET_DIR="$WORK/target"

passed=0
failed=0

# crate <dir> <name> [extra Cargo.toml lines...] — a package with an empty main
crate() {
  local dir="$1" name="$2"
  shift 2
  mkdir -p "$dir/src"
  {
    printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n' "$name"
    printf '%s\n' "$@"
  } >"$dir/Cargo.toml"
  printf 'fn main() {}\n' >"$dir/src/main.rs"
}

# library <dir> <name> [extra Cargo.toml lines...] — a library package
library() {
  local dir="$1" name="$2"
  shift 2
  mkdir -p "$dir/src"
  {
    printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n' "$name"
    printf '%s\n' "$@"
  } >"$dir/Cargo.toml"
  : >"$dir/src/lib.rs"
}

# run_case <name> <expected exit> <expected line...>
run_case() {
  local name="$1" expected="$2"
  shift 2
  local tree="$WORK/$name" out rc=0
  out="$(bash "$GATE" "$tree" 2>&1)" || rc=$?
  local ok=true line
  [[ $rc == "$expected" ]] || ok=false
  for line in "$@"; do
    grep -Fqx -- "$line" <<<"$out" || ok=false
  done
  if [[ $ok == true ]]; then
    echo "PASS $name (exit $rc)"
    passed=$((passed + 1))
  else
    echo "FAIL $name: expected exit $expected and lines [$*], got exit $rc:"
    printf '%s\n' "$out" | sed 's/^/    /'
    failed=$((failed + 1))
  fi
}

mkdir -p "$WORK/empty/templates" "$WORK/empty/scaffolds"
run_case empty 1 "FAIL — found no Cargo.toml under $WORK/empty/templates or $WORK/empty/scaffolds"

crate "$WORK/ok/templates/app" app '[workspace]'
run_case ok 0 "OK — templates/app/Cargo.toml" "OK — 1 standalone workspace(s) checked"

crate "$WORK/secondbroken/scaffolds/first" first '[workspace]'
crate "$WORK/secondbroken/templates/second" second '[workspace]'
printf 'fn main() { let _: u8 = "not a u8"; }\n' >"$WORK/secondbroken/templates/second/src/main.rs"
crate "$WORK/secondbroken/templates/third" third '[workspace]'
printf 'fn main() { let _: u8 = "not a u8"; }\n' >"$WORK/secondbroken/templates/third/src/main.rs"
run_case secondbroken 1 \
  "OK — scaffolds/first/Cargo.toml" \
  "FAIL — templates/second/Cargo.toml: cargo check --workspace --all-targets failed" \
  "FAIL — templates/third/Cargo.toml: cargo check --workspace --all-targets failed"

crate "$WORK/brokentest/templates/app" app '[workspace]'
printf 'fn main() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let _: u8 = "not a u8"; }\n}\n' \
  >"$WORK/brokentest/templates/app/src/main.rs"
run_case brokentest 1 "FAIL — templates/app/Cargo.toml: cargo check --workspace --all-targets failed"

crate "$WORK/noworkspace/templates/app" app
run_case noworkspace 1 \
  "FAIL — templates/app/Cargo.toml: declares no [workspace] table and no discovered workspace lists it, so no command here checks it; give it its own [workspace] table"

crate "$WORK/member/templates/app" app '[dependencies]' 'part = { path = "part" }' '[workspace]' 'members = ["part"]'
library "$WORK/member/templates/app/part" part
run_case member 0 "OK — templates/app/Cargo.toml"

crate "$WORK/testingfeature/templates/app" app '[dependencies]' 'part = { path = "part", features = ["testing"] }' '[workspace]'
library "$WORK/testingfeature/templates/app/part" part '[features]' 'testing = []'
run_case testingfeature 1 "FAIL — templates/app/Cargo.toml: resolves test-only features part/testing"

crate "$WORK/deniedfeature/templates/app" app '[dependencies]' 'scp-platform = { path = "platform", features = ["in-memory-custody"] }' '[workspace]'
library "$WORK/deniedfeature/templates/app/platform" scp-platform '[features]' 'in-memory-custody = []'
run_case deniedfeature 1 "FAIL — templates/app/Cargo.toml: resolves test-only features scp-platform/in-memory-custody"

crate "$WORK/devtesting/templates/app" app '[dev-dependencies]' 'part = { path = "part", features = ["testing"] }' '[workspace]'
library "$WORK/devtesting/templates/app/part" part '[features]' 'testing = []'
run_case devtesting 0 "OK — templates/app/Cargo.toml"

echo "$passed passed, $failed failed"
((failed == 0))
