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
# It also requires two things of the exit-fence bans (spec §17.6, Connections
# at Process Exit). The workspace `.clippy.toml` holds every entry of
# EXIT_FENCE_ENTRIES below, and every other clippy configuration that git
# tracks, `clippy.toml` or `.clippy.toml` at any depth, holds every
# `disallowed-methods` and `await-holding-invalid-types` entry of the
# workspace `.clippy.toml`. Clippy reads only the configuration nearest the
# crate it lints, so a crate with its own configuration file is otherwise
# linted without the bans, and a new configuration file anywhere is checked
# from the commit that adds it. `crates/scp-sqlite-pools/clippy.toml` omits
# exactly the eight `rusqlite::Connection` constructor entries, because that
# crate is the one that calls them. Entries compare by table and path, read
# with Python's TOML parser, so an entry written as a bare string counts as
# well as one written as an inline table.
#
# Usage:
#   bash scripts/check-runtime-clippy-config.sh             # check this repository
#   bash scripts/check-runtime-clippy-config.sh --self-test # prove the check fails on planted trees
#
# Exit codes:
#   0 — every runtime crate's clippy.toml matches core's, the workspace holds
#       every exit-fence entry, and every other configuration holds the
#       workspace's ban entries
#   1 — a copy is missing or differs, no runtime crate directory exists, the
#       workspace lacks an exit-fence entry, a configuration lacks a workspace
#       ban entry or does not parse, or a self-test expectation failed

set -euo pipefail

REFERENCE_REL="crates/scp-runtime-core/clippy.toml"
WORKSPACE_REL=".clippy.toml"
# The crate that opens connections, and the entries its configuration omits.
POOL_CRATE_REL="crates/scp-sqlite-pools/clippy.toml"
POOL_EXEMPT_PREFIX=$'disallowed-methods\trusqlite::Connection::'
POOL_EXEMPT_COUNT=8

# The exit-fence entries the workspace configuration must hold, as
# "<table><TAB><path>": the eight rusqlite::Connection constructors, SQLite's
# two open functions, the two process exits, and the connection guard that no
# await may hold (spec §17.6, Connections at Process Exit).
EXIT_FENCE_ENTRIES=(
    $'disallowed-methods\trusqlite::Connection::open'
    $'disallowed-methods\trusqlite::Connection::open_with_flags'
    $'disallowed-methods\trusqlite::Connection::open_with_flags_and_vfs'
    $'disallowed-methods\trusqlite::Connection::open_in_memory'
    $'disallowed-methods\trusqlite::Connection::open_in_memory_with_flags'
    $'disallowed-methods\trusqlite::Connection::open_in_memory_with_flags_and_vfs'
    $'disallowed-methods\trusqlite::Connection::from_handle'
    $'disallowed-methods\trusqlite::Connection::from_handle_owned'
    $'disallowed-methods\tlibsqlite3_sys::sqlite3_open'
    $'disallowed-methods\tlibsqlite3_sys::sqlite3_open_v2'
    $'disallowed-methods\tstd::process::exit'
    $'disallowed-methods\tlibc::exit'
    $'await-holding-invalid-types\tscp_sqlite_pools::ConnectionGuard'
)

# ban_entries <file> — print each `disallowed-methods` and
# `await-holding-invalid-types` entry of <file> as "<table><TAB><path>", one
# per line, sorted. Clippy takes an entry as a bare path string or as a table
# with a `path` key, and names each table with `-` or `_`. Returns 1 with a
# message when the file does not parse or an entry has neither form.
ban_entries() {
    python3.12 - "$1" <<'PY'
import sys, tomllib
path = sys.argv[1]
try:
    with open(path, "rb") as f:
        data = tomllib.load(f)
except (OSError, tomllib.TOMLDecodeError) as e:
    print(f"does not parse: {path}: {e}", file=sys.stderr)
    sys.exit(1)
out = set()
for table in ("disallowed-methods", "await-holding-invalid-types"):
    for key in {table, table.replace("-", "_")}:
        for entry in data.get(key, []):
            name = entry if isinstance(entry, str) else entry.get("path") if isinstance(entry, dict) else None
            if not isinstance(name, str):
                print(f"an entry of {key} in {path} has no path: {entry!r}", file=sys.stderr)
                sys.exit(1)
            out.add(f"{table}\t{name}")
print("\n".join(sorted(out)))
PY
}

# config_files <root> — print every clippy configuration git tracks under
# <root> other than the workspace `.clippy.toml`, one path per line. Returns 1
# when git cannot list the tree, so an unreadable tree never reads as one with
# no configuration.
config_files() {
    local listed
    if ! listed="$(git -C "$1" ls-files -- ':(glob)**/clippy.toml' ':(glob)**/.clippy.toml' 2>/dev/null)"; then
        printf 'git ls-files failed under %s\n' "$1"
        return 1
    fi
    if [[ -z "$listed" ]]; then
        printf 'git tracks no clippy configuration under %s\n' "$1"
        return 1
    fi
    grep -vxF -- "$WORKSPACE_REL" <<<"$listed" || true
}

# check_bans <root> — print one line per missing entry; return 1 on any.
check_bans() {
    local root="$1" workspace="$1/$WORKSPACE_REL" rel entry bad=0 required have exempt
    if [[ ! -f "$workspace" ]]; then
        printf 'workspace %s does not exist\n' "$WORKSPACE_REL"
        return 1
    fi
    if ! required="$(ban_entries "$workspace" 2>&1)"; then
        printf '%s\n' "$required"
        return 1
    fi
    for entry in "${EXIT_FENCE_ENTRIES[@]}"; do
        if ! grep -qxF -- "$entry" <<<"$required"; then
            printf 'the workspace %s lacks the exit-fence entry: %s\n' "$WORKSPACE_REL" "${entry/$'\t'/: }"
            bad=1
        fi
    done
    local configs
    if ! configs="$(config_files "$root")"; then
        printf '%s\n' "$configs"
        return 1
    fi
    while IFS= read -r rel; do
        [[ -n "$rel" ]] || continue
        if ! have="$(ban_entries "$root/$rel" 2>&1)"; then
            printf '%s\n' "$have"
            bad=1
            continue
        fi
        exempt=0
        while IFS= read -r entry; do
            [[ -n "$entry" ]] || continue
            if [[ "$rel" == "$POOL_CRATE_REL" && "$entry" == "$POOL_EXEMPT_PREFIX"* ]]; then
                exempt=$((exempt + 1))
                continue
            fi
            if ! grep -qxF -- "$entry" <<<"$have"; then
                printf 'lacks a workspace ban entry: %s: %s\n' "$rel" "${entry/$'\t'/: }"
                bad=1
            fi
        done <<<"$required"
        if [[ "$rel" == "$POOL_CRATE_REL" && "$exempt" -ne "$POOL_EXEMPT_COUNT" ]]; then
            printf 'the workspace holds %d rusqlite::Connection entries; %s is exempt for exactly %d\n' \
                "$exempt" "$POOL_CRATE_REL" "$POOL_EXEMPT_COUNT"
            bad=1
        fi
    done <<<"$configs"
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
    # Git stops its repository search at the planted trees, so a tree the
    # self-test leaves untracked never resolves to a repository above it.
    export GIT_CEILING_DIRECTORIES="$work"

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

    # bans_case <name> <expected substring> <description> — stage the planted
    # tree <name> in git and require check_bans to fail with the substring.
    bans_case() {
        local tree="$work/$1" got
        git -C "$tree" add -A
        if got="$(check_bans "$tree")" || [[ "$got" != *"$2"* ]]; then
            printf 'SELF-TEST FAILED: %s was not reported:\n%s\n' "$3" "$got" >&2
            rc=1
        fi
    }

    # A tree holding every ban entry passes: the workspace holds every
    # exit-fence entry plus one more (an openmls entry, written as a bare
    # string), the pool crate omits exactly the eight rusqlite::Connection
    # entries, and another crate holds the rest in either form.
    local entry ws_methods="" ws_await=""
    for entry in "${EXIT_FENCE_ENTRIES[@]}"; do
        case "$entry" in
            disallowed-methods*) ws_methods+="  { path = \"${entry#*$'\t'}\", reason = \"r\" },"$'\n' ;;
            *) ws_await+="  { path = \"${entry#*$'\t'}\", reason = \"r\" },"$'\n' ;;
        esac
    done
    ws_methods+='  "openmls_traits::crypto::OpenMlsCrypto::signature_key_gen",'$'\n'
    mkdir -p "$work/bans/crates/scp-sqlite-pools" "$work/bans/crates/scp-other"
    git -C "$work/bans" init -q
    printf 'disallowed-methods = [\n%s]\nawait-holding-invalid-types = [\n%s]\n' "$ws_methods" "$ws_await" \
        > "$work/bans/.clippy.toml"
    grep -v 'rusqlite::Connection::' "$work/bans/.clippy.toml" > "$work/bans/crates/scp-sqlite-pools/clippy.toml"
    # The other crate writes every method entry as a bare string.
    {
        printf 'disallowed-methods = [\n'
        grep -oE '"[a-z_0-9]+::[A-Za-z_0-9:]+"' <<<"$ws_methods" | sed 's/$/,/'
        printf ']\nawait-holding-invalid-types = [\n%s]\n' "$ws_await"
    } > "$work/bans/crates/scp-other/clippy.toml"
    git -C "$work/bans" add -A
    if ! out="$(check_bans "$work/bans")"; then
        printf 'SELF-TEST FAILED: a tree holding every ban entry was rejected:\n%s\n' "$out" >&2
        rc=1
    fi

    # The workspace losing an exit-fence entry fails, even when every crate
    # configuration loses it too.
    cp -R "$work/bans" "$work/root-missing"
    local f
    for f in .clippy.toml crates/scp-sqlite-pools/clippy.toml crates/scp-other/clippy.toml; do
        grep -v 'libc::exit' "$work/bans/$f" > "$work/root-missing/$f"
    done
    bans_case root-missing 'lacks the exit-fence entry: disallowed-methods: libc::exit' \
        'a workspace without an exit-fence entry'

    # A crate configuration without a workspace ban entry fails.
    cp -R "$work/bans" "$work/bans-missing"
    grep -v 'libc::exit' "$work/bans/crates/scp-other/clippy.toml" > "$work/bans-missing/crates/scp-other/clippy.toml"
    bans_case bans-missing 'crates/scp-other/clippy.toml: disallowed-methods: libc::exit' \
        'a missing disallowed-methods entry'

    # A crate configuration without the await-holding entry fails.
    cp -R "$work/bans" "$work/bans-await"
    printf 'disallowed-methods = []\n' > "$work/bans-await/crates/scp-other/clippy.toml"
    bans_case bans-await 'await-holding-invalid-types: scp_sqlite_pools::ConnectionGuard' \
        'a missing await-holding-invalid-types entry'

    # A workspace entry written as a bare string is required of every crate.
    cp -R "$work/bans" "$work/bans-string"
    grep -v 'signature_key_gen' "$work/bans/crates/scp-other/clippy.toml" > "$work/bans-string/crates/scp-other/clippy.toml"
    bans_case bans-string 'crates/scp-other/clippy.toml: disallowed-methods: openmls_traits::crypto::OpenMlsCrypto::signature_key_gen' \
        'a missing entry the workspace writes as a bare string'

    # A nested crate's configuration, as under crates/scp-ffi/, is checked.
    cp -R "$work/bans" "$work/nested"
    mkdir -p "$work/nested/crates/scp-ffi/napi"
    printf 'disallowed-methods = []\n' > "$work/nested/crates/scp-ffi/napi/clippy.toml"
    bans_case nested 'crates/scp-ffi/napi/clippy.toml: disallowed-methods: std::process::exit' \
        'a nested clippy.toml without the bans'

    # A crate's .clippy.toml is checked.
    cp -R "$work/bans" "$work/dotfile"
    printf 'disallowed-methods = []\n' > "$work/dotfile/crates/scp-other/.clippy.toml"
    bans_case dotfile 'crates/scp-other/.clippy.toml: disallowed-methods: std::process::exit' \
        'a crate .clippy.toml without the bans'

    # A configuration file added anywhere else is checked.
    cp -R "$work/bans" "$work/new-file"
    mkdir -p "$work/new-file/tools/probe"
    printf 'too-many-lines-threshold = 100\n' > "$work/new-file/tools/probe/clippy.toml"
    bans_case new-file 'tools/probe/clippy.toml: disallowed-methods: libc::exit' \
        'a new configuration file without the bans'

    # A configuration that does not parse fails.
    cp -R "$work/bans" "$work/unparsed"
    printf 'disallowed-methods = [\n' > "$work/unparsed/crates/scp-other/clippy.toml"
    bans_case unparsed 'does not parse: ' 'an unparseable configuration'

    # A tree git does not track fails instead of reading as one with no
    # configuration.
    mkdir -p "$work/untracked"
    cp "$work/bans/.clippy.toml" "$work/untracked/.clippy.toml"
    if out="$(check_bans "$work/untracked")" || [[ "$out" != *"git ls-files failed"* ]]; then
        printf 'SELF-TEST FAILED: a tree outside git was not reported:\n%s\n' "$out" >&2
        rc=1
    fi

    # The pool crate's exemption does not cover a ninth rusqlite::Connection
    # entry.
    cp -R "$work/bans" "$work/bans-ninth"
    sed 's/^disallowed-methods = \[$/disallowed-methods = [\n  { path = "rusqlite::Connection::open9", reason = "r" },/' \
        "$work/bans/.clippy.toml" > "$work/bans-ninth/.clippy.toml"
    sed 's/^disallowed-methods = \[$/disallowed-methods = [\n  "rusqlite::Connection::open9",/' \
        "$work/bans/crates/scp-other/clippy.toml" > "$work/bans-ninth/crates/scp-other/clippy.toml"
    bans_case bans-ninth 'exempt for exactly 8' 'a ninth exempt entry'

    # The exemption covers only the pool crate.
    cp -R "$work/bans" "$work/bans-other"
    grep -v 'rusqlite::Connection::open_in_memory"' "$work/bans/crates/scp-other/clippy.toml" \
        > "$work/bans-other/crates/scp-other/clippy.toml"
    bans_case bans-other 'crates/scp-other/clippy.toml: disallowed-methods: rusqlite::Connection::open_in_memory' \
        'another crate omitting a rusqlite::Connection entry'

    if [[ "$rc" -eq 0 ]]; then
        printf 'self-test: identical tree passes; missing copy, one-byte difference and empty tree fail\n'
        printf 'self-test: a tree holding every ban entry passes; a workspace without an exit-fence entry, a missing method entry, a missing await entry, a missing bare-string entry, a nested configuration, a crate .clippy.toml, a new configuration file, an unparseable configuration, a tree outside git, a ninth exempt entry and an exemption outside the pool crate fail\n'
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
    printf 'PASSED: %s holds every exit-fence entry, and every other clippy configuration git tracks holds its ban entries\n' "$WORKSPACE_REL"
else
    printf 'FAILED: a crate clippy configuration lacks a workspace ban entry (spec §17.6):\n%s\n' "$out" >&2
    printf 'Copy each listed entry from %s into the crate configuration unchanged.\n' "$WORKSPACE_REL" >&2
    status=1
fi
exit "$status"
