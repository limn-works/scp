#!/usr/bin/env bash
# Cases for scripts/check-standalone-crates.sh.
#
# THE CRITERION is the one the gate's header states: exit 1 when it finds no
# Cargo.toml, when cargo places a discovered manifest in no workspace under
# templates/ or scaffolds/, when a root commits its own Cargo.lock or the tree has no
# Cargo.lock to seed from, when clippy with warnings denied or the tests fail for a
# root, or when a root's non-dev graph over every target reaches a local crate outside
# PERMITTED_CRATES or a feature outside PERMITTED_ALLOWLIST; exit 0 otherwise. Each
# case builds a fixture tree in `mktemp -d`, runs the real gate on it with real cargo,
# and asserts the exit code and the OK or FAIL line that names the outcome, so a case
# cannot pass on the wrong outcome.
#
# The step each case fails without (each is a mutant run in the fix-round report):
#   empty           the zero-discovery check
#   noworkspace     cargo locate-project as the membership test
#   rootmember      the check that the root sits under templates/ or scaffolds/
#   secondbroken    running every root after a failing one
#   lintwarning     `-D warnings` on clippy
#   brokentest      `--all-targets` on clippy
#   failingtest     the cargo test step
#   memberbroken    `--workspace` on clippy
#   memberfailing   `--workspace` on cargo test
#   member          `--workspace` on the members' cargo tree (part reads as a
#                   non-member crate outside PERMITTED_CRATES)
#   membertesting   `--workspace` on the features cargo tree, and the feature rule
#                   applied to members
#   scptestingdep   the PERMITTED_CRATES rule
#   deniedfeature   the PERMITTED_ALLOWLIST rule
#   novelfeature    the same rule, on a name no denylist holds
#   targettesting   `--target all` on the features cargo tree
#   repeated        stripping the ` (*)` cargo tree appends to a repeated package,
#                   and `--color never` on the features cargo tree (this case
#                   expects exit 0)
#   devtesting      `no-dev` (this case expects exit 0)
#   badlock         copying the tree's Cargo.lock into the root
#   nolock          the refusal when the tree has no Cargo.lock
#   committedlock   the refusal of a Cargo.lock git tracks inside a root
#   lint-*, test-*  what `--only` keeps and drops: each half passes the tree the other
#                   half rejects and rejects its own, and the lint half keeps the
#                   feature rule
#   only-typo       the refusal of an `--only` value that names no half
#   part-*          each of two `--part`s checks the roots the other leaves out, and a part
#                   that names none is refused
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
GATE="$REPO_ROOT/scripts/check-standalone-crates.sh"
WORK="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$WORK"' EXIT
export CARGO_TARGET_DIR="$WORK/target"
# As the CI workflow sets it; cargo then colors the output the gate parses unless the
# gate turns color off.
export CARGO_TERM_COLOR=always

passed=0
failed=0

# package <dir> <name> <bin|lib> [extra Cargo.toml lines...]
package() {
  local dir="$1" name="$2" kind="$3"
  shift 3
  mkdir -p "$dir/src"
  {
    printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n' "$name"
    printf '%s\n' "$@"
  } >"$dir/Cargo.toml"
  if [[ $kind == bin ]]; then
    printf 'fn main() {}\n' >"$dir/src/main.rs"
  else
    : >"$dir/src/lib.rs"
  fi
}

# tree <name> — a fixture tree with a lockfile the gate seeds each root from
tree() {
  mkdir -p "$WORK/$1"
  printf 'version = 4\n' >"$WORK/$1/Cargo.lock"
}

# run_case <name> <expected exit> <expected line...>
# ONLY passes the gate `--only $ONLY`, PART passes it `--part $PART`, and TREE_NAME names a tree other than <name>.
run_case() {
  local name="$1" expected="$2"
  shift 2
  local out rc=0
  # Every tree shares one target directory and one package name, so cargo would take a
  # tree written before the last build for that build's own unchanged source.
  [[ -z ${TREE_NAME:-} ]] || find "$WORK/$TREE_NAME" -name '*.rs' -exec touch {} +
  out="$(bash "$GATE" ${ONLY:+--only "$ONLY"} ${PART:+--part "$PART"} "$WORK/${TREE_NAME:-$name}" 2>&1)" || rc=$?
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

APP=templates/app/Cargo.toml
# The SCP-named fixture crates sit under the tree's crates/, outside every root, as the
# repository's crates do: cargo makes a path dependency inside a root's directory an
# implicit member, which the member rule judges instead.

tree empty
mkdir -p "$WORK/empty/templates" "$WORK/empty/scaffolds"
run_case empty 1 "FAIL — found no Cargo.toml under $WORK/empty/templates or $WORK/empty/scaffolds"

tree ok
package "$WORK/ok/templates/app" app bin '[workspace]'
run_case ok 0 "OK — $APP" "OK — 1 standalone workspace(s) checked"

# A manifest under a parent workspace that does not list it: cargo refuses it.
tree noworkspace
printf '[workspace]\nmembers = []\n' >"$WORK/noworkspace/Cargo.toml"
package "$WORK/noworkspace/templates/app" app bin
out="$(bash "$GATE" "$WORK/noworkspace" 2>&1)" && rc=0 || rc=$?
if [[ $rc == 1 ]] && grep -q "^FAIL — $APP: cargo places it in no workspace (.*give it its own \[workspace\] table$" <<<"$out"; then
  echo "PASS noworkspace (exit $rc)"
  passed=$((passed + 1))
else
  echo "FAIL noworkspace: expected exit 1 and a 'cargo places it in no workspace' line, got exit $rc:"
  printf '%s\n' "$out" | sed 's/^/    /'
  failed=$((failed + 1))
fi

# A manifest the tree's root workspace lists: its root is outside templates/.
tree rootmember
printf '[workspace]\nmembers = ["templates/app"]\n' >"$WORK/rootmember/Cargo.toml"
package "$WORK/rootmember/templates/app" app bin
run_case rootmember 1 \
  "FAIL — $APP: its workspace root is $WORK/rootmember/Cargo.toml, outside templates/ and scaffolds/; give it its own [workspace] table"

tree secondbroken
package "$WORK/secondbroken/scaffolds/first" first bin '[workspace]'
package "$WORK/secondbroken/templates/second" second bin '[workspace]'
printf 'fn main() { let _: u8 = "not a u8"; }\n' >"$WORK/secondbroken/templates/second/src/main.rs"
package "$WORK/secondbroken/templates/third" third bin '[workspace]'
printf 'fn main() { let _: u8 = "not a u8"; }\n' >"$WORK/secondbroken/templates/third/src/main.rs"
run_case secondbroken 1 \
  "OK — scaffolds/first/Cargo.toml" \
  "FAIL — templates/second/Cargo.toml: cargo clippy --workspace --all-targets -- -D warnings failed" \
  "FAIL — templates/third/Cargo.toml: cargo clippy --workspace --all-targets -- -D warnings failed"

tree lintwarning
package "$WORK/lintwarning/templates/app" app bin '[workspace]'
printf 'fn main() {\n    let unused = 1;\n}\n' >"$WORK/lintwarning/templates/app/src/main.rs"
run_case lintwarning 1 "FAIL — $APP: cargo clippy --workspace --all-targets -- -D warnings failed"

tree brokentest
package "$WORK/brokentest/templates/app" app bin '[workspace]'
printf 'fn main() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let _: u8 = "not a u8"; }\n}\n' \
  >"$WORK/brokentest/templates/app/src/main.rs"
run_case brokentest 1 "FAIL — $APP: cargo clippy --workspace --all-targets -- -D warnings failed"

tree failingtest
package "$WORK/failingtest/templates/app" app bin '[workspace]'
printf 'fn main() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        assert!(std::hint::black_box(false));\n    }\n}\n' \
  >"$WORK/failingtest/templates/app/src/main.rs"
run_case failingtest 1 "FAIL — $APP: cargo test --workspace --all-targets failed"

# A member the root does not depend on, which does not compile.
tree memberbroken
package "$WORK/memberbroken/templates/app" app bin '[workspace]' 'members = ["broken"]'
package "$WORK/memberbroken/templates/app/broken" broken lib
printf 'pub fn f() -> u8 { "not a u8" }\n' >"$WORK/memberbroken/templates/app/broken/src/lib.rs"
run_case memberbroken 1 "FAIL — $APP: cargo clippy --workspace --all-targets -- -D warnings failed"

# A member the root does not depend on, whose test fails.
tree memberfailing
package "$WORK/memberfailing/templates/app" app bin '[workspace]' 'members = ["part"]'
package "$WORK/memberfailing/templates/app/part" part lib
printf '#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        assert!(std::hint::black_box(false));\n    }\n}\n' \
  >"$WORK/memberfailing/templates/app/part/src/lib.rs"
run_case memberfailing 1 "FAIL — $APP: cargo test --workspace --all-targets failed"

tree member
package "$WORK/member/templates/app" app bin '[dependencies]' 'part = { path = "part" }' '[workspace]' 'members = ["part"]'
package "$WORK/member/templates/app/part" part lib
run_case member 0 "OK — $APP" "OK — 1 standalone workspace(s) checked"

# Member `user`, which the root does not depend on, enables `part/testing` on member `part`.
tree membertesting
package "$WORK/membertesting/templates/app" app bin '[workspace]' 'members = ["user", "part"]'
package "$WORK/membertesting/templates/app/user" user lib '[dependencies]' 'part = { path = "../part", features = ["testing"] }'
package "$WORK/membertesting/templates/app/part" part lib '[features]' 'testing = []'
run_case membertesting 1 "FAIL — $APP: resolves what a shipped build may not: feature part/testing"

tree scptestingdep
package "$WORK/scptestingdep/templates/app" app bin '[dependencies]' 'scp-testing = { path = "../../crates/scp-testing" }' '[workspace]'
package "$WORK/scptestingdep/crates/scp-testing" scp-testing lib
run_case scptestingdep 1 "FAIL — $APP: resolves what a shipped build may not: crate scp-testing"

tree deniedfeature
package "$WORK/deniedfeature/templates/app" app bin '[dependencies]' 'scp-platform = { path = "../../crates/scp-platform", features = ["in-memory-custody"] }' '[workspace]'
package "$WORK/deniedfeature/crates/scp-platform" scp-platform lib '[features]' 'in-memory-custody = []'
run_case deniedfeature 1 "FAIL — $APP: resolves what a shipped build may not: feature scp-platform/in-memory-custody"

tree novelfeature
package "$WORK/novelfeature/templates/app" app bin '[dependencies]' 'scp-platform = { path = "../../crates/scp-platform", features = ["never-named-anywhere"] }' '[workspace]'
package "$WORK/novelfeature/crates/scp-platform" scp-platform lib '[features]' 'never-named-anywhere = []'
run_case novelfeature 1 "FAIL — $APP: resolves what a shipped build may not: feature scp-platform/never-named-anywhere"

# A dependency only a Windows target takes; the host resolution never reaches it.
tree targettesting
package "$WORK/targettesting/templates/app" app bin "[target.'cfg(windows)'.dependencies]" 'scp-platform = { path = "../../crates/scp-platform", features = ["testing"] }' '[workspace]'
package "$WORK/targettesting/crates/scp-platform" scp-platform lib '[features]' 'testing = []'
run_case targettesting 1 "FAIL — $APP: resolves what a shipped build may not: feature scp-platform/testing"

# scp-platform, which has a dependency, is reached through two of its features, so
# cargo tree prints its package line a second time with ` (*)`.
tree repeated
package "$WORK/repeated/templates/app" app bin '[dependencies]' 'scp-platform = { path = "../../crates/scp-platform" }' 'scp-clock = { path = "../../crates/scp-clock" }' '[workspace]'
package "$WORK/repeated/crates/scp-clock" scp-clock lib '[dependencies]' 'scp-platform = { path = "../scp-platform", features = ["sqlite"] }'
package "$WORK/repeated/crates/scp-platform" scp-platform lib '[dependencies]' 'scp-alloc = { path = "../scp-alloc" }' '[features]' 'default = []' 'sqlite = []'
package "$WORK/repeated/crates/scp-alloc" scp-alloc lib
run_case repeated 0 "OK — $APP"

tree devtesting
package "$WORK/devtesting/templates/app" app bin '[dev-dependencies]' 'scp-platform = { path = "../../crates/scp-platform", features = ["testing"] }' '[workspace]'
package "$WORK/devtesting/crates/scp-platform" scp-platform lib '[features]' 'testing = []'
run_case devtesting 0 "OK — $APP"

# The tree's lockfile does not parse, so a root seeded from it fails to build.
tree badlock
printf 'this is not a lockfile\n' >"$WORK/badlock/Cargo.lock"
package "$WORK/badlock/templates/app" app bin '[workspace]'
run_case badlock 1 "FAIL — $APP: cargo clippy --workspace --all-targets -- -D warnings failed"

mkdir -p "$WORK/nolock"
package "$WORK/nolock/templates/app" app bin '[workspace]'
run_case nolock 1 "FAIL — $APP: no repository Cargo.lock at $WORK/nolock/Cargo.lock to build it against"

tree committedlock
package "$WORK/committedlock/templates/app" app bin '[workspace]'
printf 'version = 4\n' >"$WORK/committedlock/templates/app/Cargo.lock"
git -C "$WORK/committedlock" init -q
git -C "$WORK/committedlock" add -- templates/app/Cargo.lock
run_case committedlock 1 \
  "FAIL — templates/app/Cargo.lock: a standalone crate commits no Cargo.lock; this gate copies the repository's lockfile there"

ONLY=lint TREE_NAME=lintwarning run_case lint-lintwarning 1 "FAIL — $APP: cargo clippy --workspace --all-targets -- -D warnings failed"
ONLY=lint TREE_NAME=failingtest run_case lint-failingtest 0 "OK — $APP" "OK — 1 standalone workspace(s) checked (lint only)"
ONLY=lint TREE_NAME=deniedfeature run_case lint-deniedfeature 1 "FAIL — $APP: resolves what a shipped build may not: feature scp-platform/in-memory-custody"
ONLY=test TREE_NAME=deniedfeature run_case test-deniedfeature 0 "OK — $APP" "OK — 1 standalone workspace(s) checked (test only)"
ONLY=test TREE_NAME=failingtest run_case test-failingtest 1 "FAIL — $APP: cargo test --workspace --all-targets failed"
ONLY=tests TREE_NAME=ok run_case only-typo 1 "FAIL — --only takes lint or test, not 'tests'"

# Three roots, of which only the second fails its tests.
tree three
package "$WORK/three/scaffolds/a" a bin '[workspace]'
package "$WORK/three/scaffolds/b" b bin '[workspace]'
printf 'fn main() {}\n#[test]\nfn fails() {\n    panic!();\n}\n' >"$WORK/three/scaffolds/b/src/main.rs"
package "$WORK/three/templates/c" c bin '[workspace]'
ONLY=test PART=1/2 TREE_NAME=three run_case part-first 0 "OK — scaffolds/a/Cargo.toml" "OK — templates/c/Cargo.toml" \
  "OK — 2 standalone workspace(s) checked (test only) (part 1/2)"
ONLY=test PART=2/2 TREE_NAME=three run_case part-second 1 \
  "FAIL — scaffolds/b/Cargo.toml: cargo test --workspace --all-targets failed" \
  "FAIL — 1 problem(s) across 1 standalone workspace(s)"
PART=3/2 TREE_NAME=ok run_case part-out-of-range 1 "FAIL — --part takes I/N with I from 1 to N, not '3/2'"

echo "$passed passed, $failed failed"
((failed == 0))
