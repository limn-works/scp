#!/usr/bin/env bash
# check-runtime-clippy-config.sh — every scp-runtime* crate carries the same
# clippy.toml (ADR-070).
#
# Clippy reads only the configuration file nearest the crate being linted, so
# the workspace `.clippy.toml` does not reach a runtime crate. The ADR-049
# disallowed-types ban (std/tokio Mutex, tokio RwLock) and the openmls
# signer-storage disallowed-methods ban live in `crates/scp-runtime-core/clippy.toml`.
# ADR-070 split scp-runtime into 16 crates; a crate whose copy is missing or
# differs is linted without those bans. This gate requires every
# `crates/scp-runtime*/` directory to hold a `clippy.toml` byte-identical to
# core's copy.
#
# It also requires every `crates/*/clippy.toml` to hold every
# `disallowed-methods` and `await-holding-invalid-types` entry of the
# workspace `.clippy.toml`, so a crate with its own configuration is not linted
# without the exit-fence bans (spec §17.6, Connections at Process Exit).
# `crates/scp-sqlite-pools/clippy.toml` omits exactly the eight
# `rusqlite::Connection` constructor entries, because that crate is the one
# that calls them.
#
# Usage:
#   bash scripts/check-runtime-clippy-config.sh             # check this repository
#   bash scripts/check-runtime-clippy-config.sh --self-test # prove the check fails on planted trees
#
# Exit codes:
#   0 — every runtime crate's clippy.toml matches core's, and every crate's
#       clippy.toml holds the workspace's ban entries
#   1 — a copy is missing or differs, no runtime crate directory exists, a
#       crate's clippy.toml lacks a workspace ban entry, or a self-test
#       expectation failed

set -euo pipefail

REFERENCE_REL="crates/scp-runtime-core/clippy.toml"
WORKSPACE_REL=".clippy.toml"
# The crate that opens connections, and the entries its configuration omits.
POOL_CRATE_REL="crates/scp-sqlite-pools/clippy.toml"
POOL_EXEMPT_PREFIX='{ path = "rusqlite::Connection::'
POOL_EXEMPT_COUNT=8

# ban_entries <file> — print each `disallowed-methods` and
# `await-holding-invalid-types` entry of <file>, trimmed, one per line.
ban_entries() {
    awk '
        /^[[:space:]]*(disallowed-methods|await-holding-invalid-types)[[:space:]]*=[[:space:]]*\[/ { inside = 1; next }
        inside && /^[[:space:]]*\]/ { inside = 0; next }
        inside && /^[[:space:]]*\{/ { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); sub(/,$/, ""); print }
    ' "$1"
}

# check_bans <root> — print one line per crate configuration that lacks a
# workspace ban entry; return 1 on any.
check_bans() {
    local root="$1" workspace="$1/$WORKSPACE_REL" file rel entry bad=0 required exempt
    if [[ ! -f "$workspace" ]]; then
        printf 'workspace %s does not exist\n' "$WORKSPACE_REL"
        return 1
    fi
    required="$(ban_entries "$workspace")"
    if [[ -z "$required" ]]; then
        printf 'workspace %s holds no ban entry\n' "$WORKSPACE_REL"
        return 1
    fi
    for file in "$root"/crates/*/clippy.toml; do
        [[ -f "$file" ]] || continue
        rel="${file#"$root"/}"
        local have
        have="$(ban_entries "$file")"
        exempt=0
        while IFS= read -r entry; do
            if [[ "$rel" == "$POOL_CRATE_REL" && "$entry" == "$POOL_EXEMPT_PREFIX"* ]]; then
                exempt=$((exempt + 1))
                continue
            fi
            if ! grep -qxF -- "$entry" <<<"$have"; then
                printf 'lacks a workspace ban entry: %s: %s\n' "$rel" "${entry%%, reason*}"
                bad=1
            fi
        done <<<"$required"
        if [[ "$rel" == "$POOL_CRATE_REL" && "$exempt" -ne "$POOL_EXEMPT_COUNT" ]]; then
            printf 'the workspace holds %d rusqlite::Connection entries; %s is exempt for exactly %d\n' \
                "$exempt" "$POOL_CRATE_REL" "$POOL_EXEMPT_COUNT"
            bad=1
        fi
    done
    return "$bad"
}

# check_tree <root> — print one line per offending directory; return 1 on any.
check_tree() {
    local root="$1" reference="$1/$REFERENCE_REL" dir found=0 bad=0
    if [[ ! -f "$reference" ]]; then
        printf 'reference %s does not exist\n' "$REFERENCE_REL"
        return 1
    fi
    for dir in "$root"/crates/scp-runtime*/; do
        [[ -d "$dir" ]] || continue
        found=$((found + 1))
        if [[ ! -f "$dir/clippy.toml" ]]; then
            printf 'missing: %sclippy.toml\n' "${dir#"$root"/}"
            bad=1
        elif ! cmp -s "$dir/clippy.toml" "$reference"; then
            printf 'differs from %s: %sclippy.toml\n' "$REFERENCE_REL" "${dir#"$root"/}"
            bad=1
        fi
    done
    if [[ "$found" -eq 0 ]]; then
        printf 'no crates/scp-runtime*/ directory found\n'
        return 1
    fi
    return "$bad"
}

self_test() {
    local work rc=0 out
    work="$(mktemp -d "${TMPDIR:-/tmp}/runtime-clippy-config.XXXXXX")"
    trap 'rm -rf "$work"' RETURN

    # An identical tree passes.
    mkdir -p "$work/ok/crates/scp-runtime-core" "$work/ok/crates/scp-runtime-saga"
    printf 'disallowed-types = []\n' > "$work/ok/crates/scp-runtime-core/clippy.toml"
    cp "$work/ok/crates/scp-runtime-core/clippy.toml" "$work/ok/crates/scp-runtime-saga/clippy.toml"
    if ! out="$(check_tree "$work/ok")"; then
        printf 'SELF-TEST FAILED: an identical tree was rejected:\n%s\n' "$out" >&2
        rc=1
    fi

    # A missing copy fails.
    cp -R "$work/ok" "$work/missing"
    rm "$work/missing/crates/scp-runtime-saga/clippy.toml"
    if out="$(check_tree "$work/missing")" || [[ "$out" != *"missing: crates/scp-runtime-saga/clippy.toml"* ]]; then
        printf 'SELF-TEST FAILED: a missing clippy.toml was not reported:\n%s\n' "$out" >&2
        rc=1
    fi

    # A copy that differs by one byte fails.
    cp -R "$work/ok" "$work/differs"
    printf 'disallowed-types = []\n\n' > "$work/differs/crates/scp-runtime-saga/clippy.toml"
    if out="$(check_tree "$work/differs")" || [[ "$out" != *"differs from"*"crates/scp-runtime-saga/clippy.toml"* ]]; then
        printf 'SELF-TEST FAILED: a one-byte difference was not reported:\n%s\n' "$out" >&2
        rc=1
    fi

    # A tree with no runtime crate fails.
    mkdir -p "$work/empty/crates/scp-other"
    if out="$(check_tree "$work/empty")"; then
        printf 'SELF-TEST FAILED: a tree with no runtime crate passed\n' >&2
        rc=1
    fi

    # A crate configuration that holds every workspace ban entry passes, and
    # the pool crate's may omit exactly the rusqlite::Connection entries.
    local ws_entries=""
    local i
    for i in 1 2 3 4 5 6 7 8; do
        ws_entries+="  { path = \"rusqlite::Connection::open$i\", reason = \"r\" },"$'\n'
    done
    mkdir -p "$work/bans/crates/scp-sqlite-pools" "$work/bans/crates/scp-other"
    {
        printf 'disallowed-methods = [\n%s  { path = "libc::exit", reason = "r" },\n]\n' "$ws_entries"
        printf 'await-holding-invalid-types = [\n  { path = "scp_sqlite_pools::ConnectionGuard", reason = "r" },\n]\n'
    } > "$work/bans/.clippy.toml"
    {
        printf 'disallowed-methods = [\n    { path = "libc::exit", reason = "r" },\n]\n'
        printf 'await-holding-invalid-types = [\n    { path = "scp_sqlite_pools::ConnectionGuard", reason = "r" },\n]\n'
    } > "$work/bans/crates/scp-sqlite-pools/clippy.toml"
    cp "$work/bans/.clippy.toml" "$work/bans/crates/scp-other/clippy.toml"
    if ! out="$(check_bans "$work/bans")"; then
        printf 'SELF-TEST FAILED: a tree holding every ban entry was rejected:\n%s\n' "$out" >&2
        rc=1
    fi

    # A crate configuration without a workspace ban entry fails.
    cp -R "$work/bans" "$work/bans-missing"
    grep -v 'libc::exit' "$work/bans/.clippy.toml" > "$work/bans-missing/crates/scp-other/clippy.toml"
    if out="$(check_bans "$work/bans-missing")" || [[ "$out" != *'crates/scp-other/clippy.toml: { path = "libc::exit"'* ]]; then
        printf 'SELF-TEST FAILED: a missing disallowed-methods entry was not reported:\n%s\n' "$out" >&2
        rc=1
    fi

    # A crate configuration without the await-holding entry fails.
    cp -R "$work/bans" "$work/bans-await"
    grep -v 'ConnectionGuard' "$work/bans/.clippy.toml" > "$work/bans-await/crates/scp-other/clippy.toml"
    if out="$(check_bans "$work/bans-await")" || [[ "$out" != *'ConnectionGuard'* ]]; then
        printf 'SELF-TEST FAILED: a missing await-holding-invalid-types entry was not reported:\n%s\n' "$out" >&2
        rc=1
    fi

    # The pool crate's exemption does not cover a ninth rusqlite::Connection
    # entry.
    cp -R "$work/bans" "$work/bans-ninth"
    sed 's/^disallowed-methods = \[$/disallowed-methods = [\n  { path = "rusqlite::Connection::open9", reason = "r" },/' \
        "$work/bans/.clippy.toml" > "$work/bans-ninth/.clippy.toml"
    cp "$work/bans-ninth/.clippy.toml" "$work/bans-ninth/crates/scp-other/clippy.toml"
    if out="$(check_bans "$work/bans-ninth")" || [[ "$out" != *"exempt for exactly 8"* ]]; then
        printf 'SELF-TEST FAILED: a ninth exempt entry was not reported:\n%s\n' "$out" >&2
        rc=1
    fi

    # The exemption covers only the pool crate.
    cp -R "$work/bans" "$work/bans-other"
    grep -v 'rusqlite::Connection::open3' "$work/bans/.clippy.toml" > "$work/bans-other/crates/scp-other/clippy.toml"
    if out="$(check_bans "$work/bans-other")" || [[ "$out" != *'crates/scp-other/clippy.toml: { path = "rusqlite::Connection::open3"'* ]]; then
        printf 'SELF-TEST FAILED: another crate omitting a rusqlite::Connection entry was not reported:\n%s\n' "$out" >&2
        rc=1
    fi

    if [[ "$rc" -eq 0 ]]; then
        printf 'self-test: identical tree passes; missing copy, one-byte difference and empty tree fail\n'
        printf 'self-test: a tree holding every ban entry passes; a missing method entry, a missing await entry, a ninth exempt entry and an exemption outside the pool crate fail\n'
    fi
    return "$rc"
}

if [[ "${1:-}" == "--self-test" ]]; then
    self_test
    exit $?
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
status=0
if out="$(check_tree "$REPO_ROOT")"; then
    printf 'PASSED: every crates/scp-runtime*/clippy.toml matches %s\n' "$REFERENCE_REL"
else
    printf 'FAILED: runtime crate clippy configuration drifted (ADR-070):\n%s\n' "$out" >&2
    printf 'Copy %s into each listed crate unchanged.\n' "$REFERENCE_REL" >&2
    status=1
fi
if out="$(check_bans "$REPO_ROOT")"; then
    printf 'PASSED: every crates/*/clippy.toml holds the ban entries of %s\n' "$WORKSPACE_REL"
else
    printf 'FAILED: a crate clippy configuration lacks a workspace ban entry (spec §17.6):\n%s\n' "$out" >&2
    printf 'Copy each listed entry from %s into the crate configuration unchanged.\n' "$WORKSPACE_REL" >&2
    status=1
fi
exit "$status"
