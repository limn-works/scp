#!/usr/bin/env bash
# Cases for the wrapper bans in deny.toml that keep SQLCipher connections
# inside scp-sqlite-pools and napi exports inside scp-ffi-napi (persistence
# spec §17.6, Connections at Process Exit).
#
# THE CRITERION: `cargo deny check bans` with the repository's deny.toml exits
# non-zero and names the crate when a workspace crate other than the allowed
# wrapper depends on rusqlite, on libsqlite3-sys, or on napi-derive, and exits 0
# when only the allowed wrappers depend on them.
#
# Each run writes a workspace into `mktemp -d`: `scp-sqlite-pools` depends on
# rusqlite, `scp-ffi-napi` on napi-derive, and `intruder` on all three banned
# crates. Every dependency is pinned to the version the repository's Cargo.lock
# records, and the workspace starts from a copy of that lockfile, so the run
# reads only packages the repository's own fetch put on disk and needs no
# network. The accepting case excludes `intruder` from the graph; the refusing
# case keeps it and asserts one refusal per banned crate. Deleting the
# rusqlite, libsqlite3-sys or napi-derive entry from deny.toml makes the
# refusing case fail.
#
# Usage: bash scripts/tests/deny-bans/run-tests.sh [deny.toml]
# The optional argument names another config, which is how the mutations above
# were run.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
config="${1:-$root/deny.toml}"
lock="$root/Cargo.lock"

locked_version() {
  # The version Cargo.lock records for package $1; exactly one must exist.
  local found
  found="$(awk -v name="$1" '
    $0 == "name = \"" name "\"" { getline; sub(/^version = "/, ""); sub(/"$/, ""); print }
  ' "$lock")"
  if [ -z "$found" ] || [ "$(printf '%s\n' "$found" | wc -l)" -ne 1 ]; then
    printf 'FAIL: Cargo.lock records %s as "%s", not exactly one version\n' "$1" "$found" >&2
    exit 1
  fi
  printf '%s' "$found"
}

rusqlite="$(locked_version rusqlite)"
libsqlite3_sys="$(locked_version libsqlite3-sys)"
napi_derive="$(locked_version napi-derive)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

member() {
  # member NAME DEPENDENCY-LINES...
  local name="$1"
  shift
  mkdir -p "$work/$name/src"
  : > "$work/$name/src/lib.rs"
  {
    printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\npublish = false\nlicense = "MIT"\n\n[dependencies]\n' "$name"
    printf '%s\n' "$@"
  } > "$work/$name/Cargo.toml"
}

printf '[workspace]\nresolver = "2"\nmembers = ["scp-sqlite-pools", "scp-ffi-napi", "intruder"]\n' > "$work/Cargo.toml"
cp "$lock" "$work/Cargo.lock"
member scp-sqlite-pools "rusqlite = { version = \"=$rusqlite\", default-features = false }"
member scp-ffi-napi "napi-derive = { version = \"=$napi_derive\", default-features = false }"
member intruder \
  "rusqlite = { version = \"=$rusqlite\", default-features = false }" \
  "libsqlite3-sys = { version = \"=$libsqlite3_sys\", default-features = false }" \
  "napi-derive = { version = \"=$napi_derive\", default-features = false }"

run_deny() {
  # run_deny OUTPUT-FILE EXTRA-GLOBAL-ARGS...; prints the exit code.
  # `--config` is a global argument from cargo-deny 0.20 on, the version the
  # rust-deny job in .github/workflows/ci.yml installs; `check` refuses it.
  local out="$1"
  shift
  set +e
  CARGO_NET_OFFLINE=true cargo deny --log-level error --offline \
    --manifest-path "$work/Cargo.toml" --workspace --config "$config" "$@" \
    check bans > "$out" 2>&1
  local code=$?
  set -e
  printf '%s' "$code"
}

failed=0

accepted="$work/accepted.log"
code="$(run_deny "$accepted" --exclude intruder)"
if [ "$code" -eq 0 ]; then
  printf 'OK: only the wrappers depend on the banned crates, and bans passes\n'
else
  printf 'FAIL: bans refused a workspace in which only the wrappers depend on the banned crates (exit %s):\n' "$code"
  cat "$accepted"
  failed=1
fi

refused="$work/refused.log"
code="$(run_deny "$refused")"
if [ "$code" -eq 0 ]; then
  printf 'FAIL: bans passed a workspace in which intruder depends on every banned crate\n'
  cat "$refused"
  failed=1
else
  for crate in rusqlite libsqlite3-sys napi-derive; do
    # cargo-deny reports a wrapper violation as `error[banned]: crate '<name> = <version>'
    # is explicitly banned` followed by the graph that reached it.
    if grep -q "crate '$crate = " "$refused" && grep -q "intruder" "$refused"; then
      printf 'OK: bans refuses intruder depending on %s\n' "$crate"
    else
      printf 'FAIL: bans did not refuse intruder depending on %s:\n' "$crate"
      failed=1
    fi
  done
  if [ "$failed" -ne 0 ]; then
    cat "$refused"
  fi
fi

exit "$failed"
