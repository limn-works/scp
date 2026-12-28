#!/usr/bin/env bash
# Runs the cases for scripts/ci-rustdoc-half.sh: the two runners of job rust-doc document
# every crate once between them, and a half the script does not know fails the job.
set -euo pipefail

cd "$(dirname "$0")/../../.."

SCRATCH="$(mktemp -d)"
trap 'rm -rf "$SCRATCH"' EXIT
printf '#!/bin/sh\necho documented\nexit 3\n' > "$SCRATCH/rustdoc"
chmod +x "$SCRATCH/rustdoc"

failures=0
# expect HALF STATUS OUTPUT ARGUMENT...
expect() {
  local half="$1" want="$2 $3" status=0 output
  shift 3
  output="$(PATH="$SCRATCH:$PATH" DOC_HALF="$half" scripts/ci-rustdoc-half.sh "$@" 2> /dev/null)" || status=$?
  if [ "$status $output" = "$want" ]; then
    echo "ok: half '$half' given $*"
  else
    echo "FAIL: half '$half' given $*: got '$status $output', want '$want'"
    failures=$((failures + 1))
  fi
}

# The stand-in's status 3 also shows that a crate rustdoc rejects fails its runner.
for crate in _scp_core scp_node; do
  expect bindings 3 documented --edition=2024 --crate-name "$crate" src/lib.rs
  expect runtime 0 "" --edition=2024 --crate-name "$crate" src/lib.rs
done
for crate in scp_protocol scp_runtime scp_a_crate_added_later; do
  expect runtime 3 documented --edition=2024 --crate-name "$crate" src/lib.rs
  expect bindings 0 "" --edition=2024 --crate-name "$crate" src/lib.rs
done
expect runtime 3 documented -vV
expect bindings 3 documented -vV
expect "" 1 "" --crate-name scp_node src/lib.rs
expect runtme 1 "" --crate-name scp_protocol src/lib.rs

# ci.yml runs both halves; with one missing, half of the crates would go undocumented.
halves="$(grep -Fc '        half: ["runtime", "bindings"]' .github/workflows/ci.yml)" || true
if [ "$halves" != 1 ]; then
  echo "FAIL: ci.yml has $halves matrix lines naming both halves, want 1"
  failures=$((failures + 1))
fi

[ "$failures" = 0 ]
