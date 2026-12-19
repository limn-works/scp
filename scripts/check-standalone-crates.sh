#!/usr/bin/env bash
# Checks every standalone Cargo workspace under `templates/` and `scaffolds/`.
#
# A builder copies these crates as a production starting point (`21-documentation.md`,
# scaffolds and templates). Each declares its own `[workspace]` table, so no cargo
# command over the root workspace compiles it, and three of them once stopped compiling
# while every other job stayed green.
#
# CRITERION. The gate exits 0 only when all of these hold, and 1 otherwise:
#   1. At least one `Cargo.toml` exists under `templates/` or `scaffolds/`.
#   2. Every such `Cargo.toml` is a workspace root (it declares `[workspace]`) or a
#      member that a discovered root's `cargo metadata` lists. A manifest that is
#      neither is a crate this gate cannot check, and it fails.
#   3. `cargo check --workspace --all-targets` passes for every root.
#   4. No root's resolved non-dev feature graph enables, on a crate from a local path,
#      a feature named `testing` or a feature that `NULLIFIER_CONTROL_FEATURES` in
#      `scripts/check-shipped-feature-graph.sh` names. The root `AGENTS.md` tenet "No
#      dev/test-only stand-ins in production" applies to these crates because a builder
#      ships what they copy.
#
# Discovery reads the file tree, not a list, so a crate added later is covered without
# editing this file or the workflow. Assertion 4 is a denylist: a test-only feature
# under a name neither rule matches passes it. The closed allowlist in
# `check-shipped-feature-graph.sh` covers the shipped artifacts; it does not read these
# crates.
#
# LOCKFILES. These crates commit no `Cargo.lock`. Before checking a root whose
# `Cargo.lock` git does not track, the gate copies the repository's `Cargo.lock` there,
# so the crate compiles against the versions the workspace pins. With cargo offline,
# as the CI job runs it after its fetch step, a version the root lockfile does not pin
# fails to resolve.
#
# Usage: scripts/check-standalone-crates.sh [TREE]
#   TREE defaults to the repository root; scripts/tests/standalone-crates/run-tests.sh
#   passes a fixture tree. Cargo runs from the repository root either way, so rustup
#   resolves the root `rust-toolchain.toml`. CARGO_TARGET_DIR defaults to
#   `TREE/target/standalone-crates`, one directory every root shares.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
TREE="$(cd "${1:-$REPO_ROOT}" && pwd -P)"
FEATURE_GATE="$REPO_ROOT/scripts/check-shipped-feature-graph.sh"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$TREE/target/standalone-crates}"
cd "$REPO_ROOT"

failures=0
fail() {
  echo "FAIL — $*"
  failures=$((failures + 1))
}

# The test-only feature names, read out of the shipped-feature-graph gate so the two
# gates share one list. An empty read aborts: checking against no names passes every
# crate.
denied_features=()
while IFS= read -r name; do
  denied_features+=("$name")
done < <(sed -n '/^NULLIFIER_CONTROL_FEATURES=(/,/^)/p' "$FEATURE_GATE" | grep -o '"[^"]*"' | tr -d '"')
if ((${#denied_features[@]} == 0)); then
  echo "FAIL — read no feature names out of NULLIFIER_CONTROL_FEATURES in $FEATURE_GATE"
  exit 1
fi

roots=()
others=()
while IFS= read -r -d '' manifest; do
  if grep -Eq '^[[:space:]]*\[workspace\][[:space:]]*(#.*)?$' "$manifest"; then
    roots+=("$manifest")
  else
    others+=("$manifest")
  fi
done < <(
  for dir in templates scaffolds; do
    [[ -d $TREE/$dir ]] || continue
    find "$TREE/$dir" \( -name target -o -name node_modules -o -name .build \) -prune \
      -o -name Cargo.toml -type f -print0
  done | sort -z
)

if ((${#roots[@]} + ${#others[@]} == 0)); then
  echo "FAIL — found no Cargo.toml under $TREE/templates or $TREE/scaffolds"
  exit 1
fi

members=()
for manifest in ${roots[@]+"${roots[@]}"}; do
  dir="$(dirname "$manifest")"
  rel="${manifest#"$TREE"/}"
  echo "── $rel"

  if [[ -f $TREE/Cargo.lock ]] && ! git -C "$TREE" ls-files --error-unmatch -- "${dir#"$TREE"/}/Cargo.lock" >/dev/null 2>&1; then
    cp "$TREE/Cargo.lock" "$dir/Cargo.lock"
  fi

  if ! metadata="$(cargo metadata --no-deps --format-version 1 --manifest-path "$manifest")"; then
    fail "$rel: cargo metadata failed"
    continue
  fi
  while IFS= read -r member; do
    members+=("$member")
  done < <(printf '%s' "$metadata" | grep -o '"manifest_path":"[^"]*"' | sed 's/^"manifest_path":"//; s/"$//')

  if ! cargo check --manifest-path "$manifest" --workspace --all-targets; then
    fail "$rel: cargo check --workspace --all-targets failed"
    continue
  fi

  if ! tree="$(cargo tree --target all --manifest-path "$manifest" --workspace \
    -e features,no-dev --prefix none --format '{p}|{f}')"; then
    fail "$rel: cargo tree failed, so its resolved features are unknown"
    continue
  fi
  offenders=()
  while IFS='|' read -r package features; do
    [[ $package == *" (/"* && -n $features ]] || continue
    crate="${package%% *}"
    IFS=',' read -r -a enabled <<<"$features"
    for feature in "${enabled[@]}"; do
      qualified="$crate/$feature"
      if [[ $feature == testing ]]; then
        offenders+=("$qualified")
        continue
      fi
      for denied in "${denied_features[@]}"; do
        if [[ $qualified == "$denied" ]]; then
          offenders+=("$qualified")
          break
        fi
      done
    done
  done <<<"$tree"
  if ((${#offenders[@]} > 0)); then
    fail "$rel: resolves test-only features $(printf '%s\n' "${offenders[@]}" | sort -u | paste -sd ' ' -)"
    continue
  fi
  echo "OK — $rel"
done

for manifest in ${others[@]+"${others[@]}"}; do
  listed=false
  for member in ${members[@]+"${members[@]}"}; do
    if [[ $member == "$manifest" ]]; then
      listed=true
      break
    fi
  done
  if [[ $listed == false ]]; then
    fail "${manifest#"$TREE"/}: declares no [workspace] table and no discovered workspace lists it, so no command here checks it; give it its own [workspace] table"
  fi
done

if ((failures > 0)); then
  echo "FAIL — $failures problem(s) across ${#roots[@]} standalone workspace(s)"
  exit 1
fi
echo "OK — ${#roots[@]} standalone workspace(s) checked"
