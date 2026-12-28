#!/usr/bin/env bash
# Verify scp-protocol and scp-protocol-ext have no async runtime dependencies in
# production.
set -euo pipefail

# The crates that hold the pure protocol logic (ADR-070 §1, ADR-074). Every check
# below that names scp-protocol runs over each of them.
PROTOCOL_CRATES="scp-protocol scp-protocol-ext"

# network_crates_in LISTING prints, one per line and sorted, the network
# crates named in LISTING, a `cargo tree --prefix none --format '{p}'` listing
# whose lines read "<crate> v<version>". A name matches only whole: `h2`
# matches "h2 v0.4.0" and not "oauth2 v4.4.2", and `hyper` matches neither
# "hyperlocal v0.9.0" nor a crate whose name merely contains it.
# `|| true` covers grep alone, whose exit 1 means "no line matched"; a
# failing awk or sort still fails the pipeline under pipefail.
network_crates_in() {
    echo "$1" | { grep -E '^(reqwest|hyper|hyper-util|ureq|isahc|surf|h2|rustls|tokio|async-std|smol) v' || true; } | awk '{print $1}' | sort -u
}

# ALLOWLIST is the checked-in list of every package scp-protocol's production
# graph may hold.
ALLOWLIST="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/protocol-allowed-packages.txt"

# packages_outside_allowlist LISTING ALLOWFILE prints, one per line and
# sorted, every package named in LISTING (a `cargo tree --prefix none --format
# '{p}'` listing) that ALLOWFILE does not name. Names compare whole, so
# "sha2-asm" is not allowed by "sha2". `|| true` covers grep alone.
packages_outside_allowlist() {
    local names allowed
    names=$(echo "$1" | awk 'NF {print $1}' | LC_ALL=C sort -u)
    allowed=$({ grep -vE '^[[:space:]]*(#|$)' "$2" || true; } | awk '{print $1}' | LC_ALL=C sort -u)
    LC_ALL=C comm -23 <(echo "$names") <(echo "$allowed") | { grep -v '^$' || true; }
}

# packages_from_other_sources LISTING MEMBERS prints every line of LISTING (a
# `cargo tree --prefix none --format '{p}'` listing) whose package comes from a
# source other than crates.io or a workspace member. cargo prints no source for
# a crates.io package and "(<source>)" after the version for any other: a git
# URL, a registry, or a path, a `[patch]` included. A path is allowed only
# when MEMBERS, one workspace member directory per line, holds it exactly, so
# a path outside the workspace or a patched path inside it fails. The
# trailing "(*)" duplicate and "(proc-macro)" markers are not sources.
packages_from_other_sources() {
    local line source
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        source=$(echo "$line" | sed -E 's/( \((\*|proc-macro)\))+$//' | sed -nE 's/^[^ ]+ [^ ]+ \((.*)\)$/\1/p')
        [ -n "$source" ] || continue
        if ! grep -Fxq -- "$source" <<< "$2"; then
            echo "$line"
        fi
    done <<< "$1"
}

# workspace_member_dirs prints the directory of every workspace member, one
# per line, from `cargo metadata`.
workspace_member_dirs() {
    local metadata
    metadata=$(cargo metadata --no-deps --format-version 1 2>&1) || {
        echo "ERROR: cargo metadata failed: $metadata" >&2
        return 1
    }
    echo "$metadata" | grep -oE '"manifest_path":"[^"]*"' | sed -E 's/^"manifest_path":"(.*)\/Cargo\.toml"$/\1/'
}

# runtime_sibling_edges METADATA prints "<pkg> depends on <dep>" for every
# normal or build dependency that one ADR-070 runtime domain crate takes on
# another. METADATA is `cargo metadata --no-deps --format-version 1` output. A
# domain crate is a package named `scp-runtime-*` other than
# `scp-runtime-types` and `scp-runtime-core`; each may depend on types and
# core, and on a sibling only as a dev-dependency (kind "dev"). Returns 2 when
# METADATA does not parse.
#
# The metadata goes through stdin: the workspace's output exceeds Linux's
# per-argument limit (MAX_ARG_STRLEN, 128 KiB), so passing it as argv fails the
# exec before python runs.
runtime_sibling_edges() {
    printf '%s' "$1" | python3.12 -I -c '
import json, sys
SHARED = {"scp-runtime-types", "scp-runtime-core"}
def is_domain(name):
    return name.startswith("scp-runtime-") and name not in SHARED
try:
    packages = json.load(sys.stdin)["packages"]
    edges = [(p["name"], d["name"], d.get("kind")) for p in packages for d in p.get("dependencies", [])]
except (ValueError, KeyError, TypeError):
    print("runtime_sibling_edges: metadata does not parse", file=sys.stderr)
    sys.exit(2)
for line in sorted({f"{pkg} depends on {dep}" for pkg, dep, kind in edges
                    if is_domain(pkg) and is_domain(dep) and kind in (None, "build")}):
    print(line)
'
}

# --self-test feeds network_crates_in a canned listing with two network crates
# and three names that contain a network crate's name, and requires exactly
# the two network crates back. It runs no cargo command.
if [ "${1:-}" = "--self-test" ]; then
    canned=$'sha2 v0.10.9\noauth2 v4.4.2\nh2 v0.4.0\nhyperlocal v0.9.0\nreqwest v0.12.0'
    got=$(network_crates_in "$canned")
    want=$'h2\nreqwest'
    if [ "$got" != "$want" ]; then
        echo "ERROR: network_crates_in self-test: want [$want], got [$got]"
        exit 1
    fi
    echo "network_crates_in self-test passed: matched exactly h2 and reqwest."

    # The allowlist check: a listing of allowed packages, a duplicate marker
    # and the root line passes; that listing plus reqwest, native-tls, mio or
    # a name that only extends an allowed one each fails with that name.
    allowed_listing=$'scp-protocol v0.1.0 (/src/crates/scp-protocol)\nsha2 v0.10.9\nserde v1.0.228 (*)'
    got=$(packages_outside_allowlist "$allowed_listing" "$ALLOWLIST")
    if [ -n "$got" ]; then
        echo "ERROR: packages_outside_allowlist self-test: allowed listing reported [$got]"
        exit 1
    fi
    for intruder in reqwest native-tls mio sha2-asm; do
        got=$(packages_outside_allowlist "$allowed_listing"$'\n'"$intruder v1.0.0" "$ALLOWLIST")
        if [ "$got" != "$intruder" ]; then
            echo "ERROR: packages_outside_allowlist self-test: want [$intruder], got [$got]"
            exit 1
        fi
    done
    echo "packages_outside_allowlist self-test passed: refused reqwest, native-tls, mio and sha2-asm."

    # The source check: crates.io packages, workspace members and the two
    # markers pass; a git source, a path outside the workspace, a patched
    # path inside it that no member owns, and another registry each fail with
    # that line.
    members=$'/src/crates/scp-protocol\n/src/crates/scp-did'
    sourced_listing=$'scp-protocol v0.1.0 (/src/crates/scp-protocol)\nscp-did v0.1.0 (/src/crates/scp-did) (*)\nsha2 v0.10.9\nasync-trait v0.1.89 (proc-macro) (*)'
    got=$(packages_from_other_sources "$sourced_listing" "$members")
    if [ -n "$got" ]; then
        echo "ERROR: packages_from_other_sources self-test: allowed listing reported [$got]"
        exit 1
    fi
    for foreign in \
        'openmls v0.9.0 (https://github.com/openmls/openmls?rev=be248d4b#be248d4b)' \
        'sha2 v0.10.9 (/elsewhere/sha2)' \
        'sha2 v0.10.9 (/src/vendor/sha2) (*)' \
        'sha2 v0.10.9 (registry `mirror`)' \
        'scp-did v0.1.0 (/src/crates/scp-did-fork)'; do
        got=$(packages_from_other_sources "$sourced_listing"$'\n'"$foreign" "$members")
        if [ "$got" != "$foreign" ]; then
            echo "ERROR: packages_from_other_sources self-test: want [$foreign], got [$got]"
            exit 1
        fi
    done
    echo "packages_from_other_sources self-test passed: refused a git source, two foreign paths, a registry and a non-member path."

    # The runtime sibling check: governance depending on messaging through a
    # normal edge (kind null) or a build edge is reported; a dev edge, an edge
    # to types or core, and a non-runtime package depending on a domain pass.
    sibling_meta() {
        printf '{"packages":[{"name":"scp-runtime-governance","dependencies":[{"name":"scp-runtime-core","kind":null},{"name":"scp-runtime-types","kind":null},{"name":"scp-runtime-messaging","kind":%s}]},{"name":"scp-runtime","dependencies":[{"name":"scp-runtime-messaging","kind":null}]}]}' "$1"
    }
    for kind in null '"build"'; do
        got=$(runtime_sibling_edges "$(sibling_meta "$kind")")
        if [ "$got" != "scp-runtime-governance depends on scp-runtime-messaging" ]; then
            echo "ERROR: runtime_sibling_edges self-test: kind $kind reported [$got]"
            exit 1
        fi
    done
    got=$(runtime_sibling_edges "$(sibling_meta '"dev"')")
    if [ -n "$got" ]; then
        echo "ERROR: runtime_sibling_edges self-test: a dev edge reported [$got]"
        exit 1
    fi
    if runtime_sibling_edges 'not json' >/dev/null 2>&1; then
        echo "ERROR: runtime_sibling_edges self-test: unparseable metadata passed"
        exit 1
    fi
    # The real workspace metadata, larger than one argv string may be on Linux,
    # must reach the helper and yield no edge.
    real_meta=$(cargo metadata --no-deps --format-version 1 2>/dev/null) || {
        echo "ERROR: runtime_sibling_edges self-test: cargo metadata failed"
        exit 1
    }
    if ! got=$(runtime_sibling_edges "$real_meta"); then
        echo "ERROR: runtime_sibling_edges self-test: the helper did not run on the real workspace metadata"
        exit 1
    fi
    if [ -n "$got" ]; then
        echo "ERROR: runtime_sibling_edges self-test: the real workspace reported [$got]"
        exit 1
    fi
    echo "runtime_sibling_edges self-test passed: refused a normal and a build sibling edge, allowed a dev edge."
    exit 0
fi

# runtime_domains_are_siblings: ADR-070 makes the 13 runtime domain crates
# siblings that reach one another only through core's DomainHandlers, so no
# domain crate takes a normal or build dependency on another.
runtime_domains_are_siblings() {
    local metadata edges
    metadata=$(cargo metadata --no-deps --format-version 1 2>/dev/null) || {
        echo "ERROR: cargo metadata failed"
        exit 1
    }
    edges_rc=0
    edges=$(runtime_sibling_edges "$metadata") || edges_rc=$?
    if [ "$edges_rc" -ne 0 ]; then
        echo "ERROR: the runtime sibling check did not run (helper exit $edges_rc), so no edge was checked"
        exit 1
    fi
    if [ -n "$edges" ]; then
        echo "ERROR: a runtime domain crate depends on a sibling domain crate (ADR-070):"
        echo "$edges"
        exit 1
    fi
    echo "runtime sibling check passed: no domain crate has a non-dev dependency on another."
}
runtime_domains_are_siblings

# async-trait is excluded: it's a proc-macro that generates trait impls at
# compile time and does not pull in an async runtime at run time.
#
# KNOWN LIMITATION: This check catches banned CRATE dependencies but does
# NOT catch direct std::time::SystemTime usage. SystemTime compiles on
# wasm32 but returns wrong values (epoch). The Clock trait enforcement
# (privatized free functions in scp-clock) handles that case.
# The WASM compilation check also does NOT catch SystemTime for the same
# reason — it compiles, just gives wrong results. Three complementary
# checks cover the sync invariant:
#   1. This script: no banned crate deps
#   2. check-protocol-sync.py: no async fn in production code (tree-sitter)
#   3. WASM compilation: no tokio/openmls (they don't compile on wasm32)
#   4. Clock trait: SystemTime access privatized in scp-clock
#
# `--target all` resolves the UNION of every target triple's dependency edges.
# Without it cargo evaluates each `[target.'cfg(…)'.dependencies]` table against
# the triple the runner compiles for and discards every edge whose cfg is false
# there, so a `tokio` declared under `cfg(target_os = "ios")` would be absent
# from the graph this check reads and this check would report success.
# crates/scp-protocol/Cargo.toml already carries a
# `[target.'cfg(target_arch = "wasm32")'.dependencies]` table, so the construct
# that hides an edge is in use in the very crate this gate guards. The fixture
# `assert_every_cargo_tree_resolves_every_target` in
# scripts/check-shipped-feature-graph.sh asserts this flag across every shell
# script under scripts/.
banned="tokio|scp-platform|openmls"
for crate in $PROTOCOL_CRATES; do
    echo "Checking $crate dependency tree..."
    output=$(cargo tree -p "$crate" --edges no-dev --target all 2>&1) || { echo "ERROR: cargo tree failed: $output"; exit 1; }
    matches=$(echo "$output" | grep -iE "$banned" || true)

    if [ -n "$matches" ]; then
        echo "ERROR: $crate has banned dependencies:"
        echo "$matches"
        exit 1
    fi

    echo "$crate dependency check passed: no async runtime deps."
done

# scp-kel computes key-event preimages, digests and routing ids
# (09-security-model.md §9.7.4.2), which a native node and the wasm32 browser
# client must compute alike. It declares future-returning methods
# (`KeyEventSigner`) and runs none, and draws the custody-probe nonce from
# getrandom: no async runtime, no MLS, no platform storage, no transport, no
# runtime crate.
echo "Checking scp-kel dependency tree..."
kel_banned="tokio|async-std|smol|futures-executor|scp-platform|openmls|scp-transport|scp-runtime"
kel_output=$(cargo tree -p scp-kel --edges no-dev --target all 2>&1) || { echo "ERROR: cargo tree failed: $kel_output"; exit 1; }
kel_matches=$(echo "$kel_output" | grep -iE "$kel_banned" || true)

if [ -n "$kel_matches" ]; then
    echo "ERROR: scp-kel has banned dependencies:"
    echo "$kel_matches"
    exit 1
fi

echo "scp-kel dependency check passed: no async runtime, MLS, storage, transport or runtime crate."

# scp-platform sits in Layer 0 (.docs/architecture.md §2.5.1, Layered
# Dependency Graph): its only SCP dependencies are the Layer 0 crates
# scp-crypto, scp-did, scp-kel and scp-sqlite-pools. An edge to any other SCP
# crate would lift it above the crates that depend on it. Every feature and
# every target is resolved, so an optional or cfg-gated edge cannot hide.
echo "Checking scp-platform SCP dependencies..."
platform_allowed="scp-crypto scp-did scp-kel scp-sqlite-pools"
platform_output=$(cargo tree -p scp-platform --edges normal,build --target all --all-features --depth 1 --prefix none --format '{p}' 2>&1) || { echo "ERROR: cargo tree failed: $platform_output"; exit 1; }
platform_deps=$(echo "$platform_output" | awk '{print $1}' | grep -E '^scp-' | grep -vx 'scp-platform' | sort -u || true)
platform_extra=""
for dep in $platform_deps; do
    case " $platform_allowed " in
        *" $dep "*) ;;
        *) platform_extra="$platform_extra $dep" ;;
    esac
done

if [ -n "$platform_extra" ]; then
    echo "ERROR: scp-platform depends on SCP crates outside Layer 0:$platform_extra"
    exit 1
fi

echo "scp-platform dependency check passed: SCP deps are a subset of {$platform_allowed}."

# jsonschema_has_no_resolve_features: a challenge schema compiles with a
# retriever that fetches nothing (spec 07 §7.3.4 step 1), and jsonschema's
# `resolve-http` and `resolve-file` features add retrievers that fetch over
# the network and read the file system. Its `default` feature turns both on.
# The inverse feature tree across the whole workspace, dev edges included,
# names every jsonschema feature any crate enables; none of the three may
# appear.
jsonschema_has_no_resolve_features() {
    local tree enabled
    tree=$(cargo tree --workspace --target all -e features -i jsonschema 2>&1) || {
        echo "ERROR: cargo tree failed: $tree"
        exit 1
    }
    enabled=$(echo "$tree" | grep -E 'jsonschema feature "(resolve-http|resolve-file|default)"' | sort -u || true)
    if [ -n "$enabled" ]; then
        echo "ERROR: jsonschema builds with a resolving feature:"
        echo "$enabled"
        exit 1
    fi
    echo "jsonschema feature check passed: no resolve-http, resolve-file or default."
}
jsonschema_has_no_resolve_features

# protocol_has_no_network_crates: scp-protocol-ext verifies device
# attestations offline from the bytes a candidate presents (spec 09 §9.3.1), and
# both protocol crates build for wasm32, so their production graphs hold no HTTP client, HTTP or TLS stack,
# or async runtime. Every target's edges are resolved, so a cfg-gated edge
# cannot hide.
protocol_has_no_network_crates() {
    local listing found
    listing=$(cargo tree -p "$1" --edges no-dev --target all --prefix none --format '{p}' 2>&1) || {
        echo "ERROR: cargo tree failed: $listing"
        exit 1
    }
    found=$(network_crates_in "$listing")
    if [ -n "$found" ]; then
        echo "ERROR: $1 depends on network crates:"
        echo "$found"
        exit 1
    fi
    echo "$1 network check passed: no HTTP, TLS or async runtime crate."
}
for crate in $PROTOCOL_CRATES; do protocol_has_no_network_crates "$crate"; done

# protocol_packages_are_allowlisted: the denylist above names known network
# crates and misses any it does not name (curl, native-tls, mio, socket2,
# quinn). This check compares every package of a protocol crate's production
# graph, every feature and every target resolved, against the checked-in
# ALLOWLIST and fails on any package the list does not name, so a new
# dependency of any kind needs a reviewed line in that file.
protocol_packages_are_allowlisted() {
    local listing err outside
    err=$(mktemp)
    listing=$(cargo tree -p "$1" --edges no-dev --all-features --target all --prefix none --format '{p}' 2>"$err") || {
        echo "ERROR: cargo tree failed: $(cat "$err")"
        rm -f "$err"
        exit 1
    }
    rm -f "$err"
    if [ -z "$listing" ]; then
        echo "ERROR: cargo tree printed no package for $1"
        exit 1
    fi
    # The first line is the crate itself, which is not a dependency of it.
    outside=$(packages_outside_allowlist "$(sed 1d <<< "$listing")" "$ALLOWLIST")
    if [ -n "$outside" ]; then
        echo "ERROR: $1 depends on packages outside $ALLOWLIST:"
        echo "$outside"
        exit 1
    fi
    echo "$1 allowlist check passed: every package is in $(basename "$ALLOWLIST")."
}
for crate in $PROTOCOL_CRATES; do protocol_packages_are_allowlisted "$crate"; done

# protocol_packages_come_from_crates_io: the allowlist names packages, not
# where they come from, so a `[patch]`, a git dependency or a path outside the
# workspace could swap an allowed name for other code. This check fails on
# any package of a protocol crate's production graph, every feature and every
# target resolved, whose source is neither crates.io nor a workspace member.
protocol_packages_come_from_crates_io() {
    local listing err members foreign
    err=$(mktemp)
    listing=$(cargo tree -p "$1" --edges no-dev --all-features --target all --prefix none --format '{p}' 2>"$err") || {
        echo "ERROR: cargo tree failed: $(cat "$err")"
        rm -f "$err"
        exit 1
    }
    rm -f "$err"
    members=$(workspace_member_dirs) || exit 1
    if [ -z "$members" ]; then
        echo "ERROR: cargo metadata printed no workspace member"
        exit 1
    fi
    foreign=$(packages_from_other_sources "$listing" "$members")
    if [ -n "$foreign" ]; then
        echo "ERROR: $1 depends on packages from a source other than crates.io or a workspace member:"
        echo "$foreign"
        exit 1
    fi
    echo "$1 source check passed: every package comes from crates.io or a workspace member."
}
for crate in $PROTOCOL_CRATES; do protocol_packages_come_from_crates_io "$crate"; done
