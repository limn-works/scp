#!/usr/bin/env bash
# Checks every standalone Cargo workspace under `templates/` and `scaffolds/`.
#
# A builder copies these crates as a production starting point (`21-documentation.md`,
# scaffolds and templates). Each is its own Cargo workspace, so no cargo command over
# the root workspace compiles, lints or tests it, and three of them once stopped
# compiling while every other job stayed green.
#
# CRITERION. The gate exits 0 only when all of these hold, and 1 otherwise:
#   1. At least one `Cargo.toml` exists under `templates/` or `scaffolds/`.
#   2. For every such `Cargo.toml`, `cargo locate-project --workspace` names a
#      workspace root under `templates/` or `scaffolds/`. Cargo decides membership; a
#      manifest cargo places in no workspace, or in the repository's root workspace,
#      fails.
#   3. No root has a `Cargo.lock` that git tracks. The gate copies the repository's
#      `Cargo.lock` into each root, so each crate builds against the versions the
#      workspace pins; with cargo offline, as the CI job runs it after its fetch step,
#      a version the repository lockfile does not pin fails to resolve.
#   4. `cargo clippy --workspace --all-targets -- -D warnings` passes for every root.
#   5. `cargo test --workspace --all-targets` passes for every root.
#   6. In every root's resolved graph without dev-dependencies, over every target, each
#      crate from a local path other than the root's own members is in PERMITTED_CRATES,
#      and each feature resolved on one is in PERMITTED_ALLOWLIST. Both sets come from
#      `scripts/check-shipped-feature-graph.sh` (`--print-permitted-crates`,
#      `--print-permitted-features`), so a standalone crate is held to the closed sets
#      a shipped artifact is held to (the root `AGENTS.md` tenet "No dev/test-only
#      stand-ins in production": a builder ships what they copy). A root's own members
#      are not shipped SCP crates, so the crate rule skips them, and the one feature
#      a member may resolve outside PERMITTED_ALLOWLIST is its own `default`.
#
# Discovery reads the file tree, not a list, so a crate added later is covered without
# editing this file or the workflow.
#
# Usage: scripts/check-standalone-crates.sh [--only lint|test] [--part I/N] [TREE]
#   With no `--only`, every point above is checked. CI runs the two halves in two jobs at
#   once, because the lint and the test build share no compiled unit: `--only lint` checks
#   all but point 5 and `--only test` all but points 4 and 6. Both discover the roots.
#   `--part I/N` checks the roots at positions I, I+N, I+2N of the sorted list, so the N
#   parts together check each root once whatever crates a later change adds. Points 1 and
#   2 hold for every root in each part.
#   TREE defaults to the repository root; scripts/tests/standalone-crates/run-tests.sh
#   passes a fixture tree. Cargo runs from the repository root either way, so rustup
#   resolves the root `rust-toolchain.toml`. CARGO_TARGET_DIR defaults to
#   `TREE/target/standalone-crates`, one directory every root shares.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
HALVES=" lint test "
ONLY_NOTE=""
if [[ ${1:-} == --only ]]; then
  case "${2:-}" in
    lint | test)
      HALVES=" $2 "
      ONLY_NOTE=" ($2 only)"
      ;;
    *)
      echo "FAIL — --only takes lint or test, not '${2:-}'"
      exit 1
      ;;
  esac
  shift 2
fi
PART=1 PARTS=1
if [[ ${1:-} == --part ]]; then
  if ! [[ ${2:-} =~ ^([1-9])/([1-9])$ ]] || ((BASH_REMATCH[1] > BASH_REMATCH[2])); then
    echo "FAIL — --part takes I/N with I from 1 to N, not '${2:-}'"
    exit 1
  fi
  PART=${BASH_REMATCH[1]} PARTS=${BASH_REMATCH[2]}
  ONLY_NOTE+=" (part $2)"
  shift 2
fi
runs() { [[ $HALVES == *" $1 "* ]]; }
TREE="$(cd "${1:-$REPO_ROOT}" && pwd -P)"
FEATURE_GATE="$REPO_ROOT/scripts/check-shipped-feature-graph.sh"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$TREE/target/standalone-crates}"
cd "$REPO_ROOT"

failures=0
fail() {
  echo "FAIL — $*"
  failures=$((failures + 1))
}

permitted_features="$(bash "$FEATURE_GATE" --print-permitted-features)"
permitted_crates="$(bash "$FEATURE_GATE" --print-permitted-crates)"

manifests=()
while IFS= read -r -d '' manifest; do
  manifests+=("$manifest")
done < <(
  for dir in templates scaffolds; do
    [[ -d $TREE/$dir ]] || continue
    find "$TREE/$dir" \( -name target -o -name node_modules -o -name .build \) -prune \
      -o -name Cargo.toml -type f -print0
  done | sort -z
)
if ((${#manifests[@]} == 0)); then
  echo "FAIL — found no Cargo.toml under $TREE/templates or $TREE/scaffolds"
  exit 1
fi

roots=()
for manifest in "${manifests[@]}"; do
  rel="${manifest#"$TREE"/}"
  if ! root="$(cargo locate-project --workspace --message-format plain --manifest-path "$manifest" 2>&1)"; then
    root="${root%%$'\n'*}"
    fail "$rel: cargo places it in no workspace (${root%:}), so no command here checks it; give it its own [workspace] table"
    continue
  fi
  case "$root" in
    "$TREE"/templates/* | "$TREE"/scaffolds/*) ;;
    *)
      fail "$rel: its workspace root is $root, outside templates/ and scaffolds/; give it its own [workspace] table"
      continue
      ;;
  esac
  [[ " ${roots[*]-} " == *" $root "* ]] || roots+=("$root")
done

selected=()
for ((i = PART - 1; i < ${#roots[@]}; i += PARTS)); do
  selected+=("${roots[i]}")
done

for manifest in ${selected[@]+"${selected[@]}"}; do
  dir="$(dirname "$manifest")"
  rel="${manifest#"$TREE"/}"
  echo "── $rel"

  if git -C "$TREE" ls-files --error-unmatch -- "${dir#"$TREE"/}/Cargo.lock" >/dev/null 2>&1; then
    fail "${dir#"$TREE"/}/Cargo.lock: a standalone crate commits no Cargo.lock; this gate copies the repository's lockfile there"
    continue
  fi
  if ! cp "$TREE/Cargo.lock" "$dir/Cargo.lock"; then
    fail "$rel: no repository Cargo.lock at $TREE/Cargo.lock to build it against"
    continue
  fi

  if runs lint && ! cargo clippy --manifest-path "$manifest" --workspace --all-targets -- -D warnings; then
    fail "$rel: cargo clippy --workspace --all-targets -- -D warnings failed"
    continue
  fi
  if runs test && ! cargo test --manifest-path "$manifest" --workspace --all-targets --no-fail-fast; then
    fail "$rel: cargo test --workspace --all-targets failed"
    continue
  fi

  if ! runs lint; then
    echo "OK — $rel"
    continue
  fi
  # `--color never`: CI sets CARGO_TERM_COLOR=always, which wraps the ` (*)` marker
  # below in escape codes.
  if ! members="$(cargo tree --target all --manifest-path "$manifest" --workspace \
    --color never -e no-dev --depth 0 --prefix none --format '{p}')" ||
    ! tree="$(cargo tree --target all --manifest-path "$manifest" --workspace \
      --color never -e features,no-dev --prefix none --format '{p}|{f}')"; then
    fail "$rel: cargo tree failed, so its resolved graph is unknown"
    continue
  fi
  offenders=()
  while IFS= read -r line; do
    # cargo tree marks a package it has already printed with a trailing ` (*)`.
    line="${line%" (*)"}"
    package="${line%%|*}"
    features="${line#*|}"
    [[ $package == *" (/"* ]] || continue
    crate="${package%% *}"
    member=false
    grep -Fqx -- "$package" <<<"$members" && member=true
    [[ $member == true ]] || grep -Fqx -- "$crate" <<<"$permitted_crates" || offenders+=("crate $crate")
    [[ -n $features ]] || continue
    IFS=',' read -r -a enabled <<<"$features"
    for feature in "${enabled[@]}"; do
      [[ $member == true && $feature == default ]] && continue
      grep -Fqx -- "$crate/$feature" <<<"$permitted_features" || offenders+=("feature $crate/$feature")
    done
  done <<<"$tree"
  if ((${#offenders[@]} > 0)); then
    fail "$rel: resolves what a shipped build may not: $(printf '%s\n' "${offenders[@]}" | sort -u | paste -sd ',' - | sed 's/,/, /g')"
    continue
  fi
  echo "OK — $rel"
done

if ((failures > 0)); then
  echo "FAIL — $failures problem(s) across ${#selected[@]} standalone workspace(s)"
  exit 1
fi
echo "OK — ${#selected[@]} standalone workspace(s) checked$ONLY_NOTE"
