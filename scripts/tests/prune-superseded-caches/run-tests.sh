#!/usr/bin/env bash
# Runs scripts/prune-superseded-caches.py against a stub `gh` that serves two pages of
# cache entries and records each delete.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin"

cat > "$WORK/bin/gh" <<'STUB'
#!/usr/bin/env python3.12
import json, os, re, sys

work = os.environ["STUB_WORK"]
if "DELETE" in sys.argv:
    prefix, entry = sys.argv[-1].rsplit("/", 1)
    assert prefix == "repos/o/r/actions/caches", sys.argv
    open(f"{work}/deleted", "a").write(entry + "\n")
    if entry == os.environ.get("STUB_REFUSE"):
        sys.exit(f"gh: refused (HTTP {os.environ['STUB_STATUS']})")
    sys.exit(0)
page = int(re.search(r"[?&]page=(\d+)", sys.argv[-1]).group(1))
entries = json.load(open(f"{work}/entries.json"))
print(json.dumps({"actions_caches": entries[(page - 1) * 100 : page * 100]}))
STUB
chmod +x "$WORK/bin/gh"

python3.12 - "$WORK/entries.json" <<'PY'
import json, sys

A, B = "a" * 16, "b" * 16
LONG_A, LONG_B = "a" * 64, "b" * 64
MAIN = "refs/heads/main"
rows = [
    # id, key, ref, version, day created
    (1, f"v0-rust-workspace-debug-Linux-X64-{A}-{A}-workspace-debug-Linux-x64-1-1", MAIN, "v", 1),
    (2, f"v0-rust-workspace-debug-Linux-X64-{A}-{B}-workspace-debug-Linux-x64-1-2", MAIN, "v", 3),
    (3, f"v0-rust-workspace-debug-Linux-X64-{B}-{B}-workspace-debug-Linux-x64-1-3", MAIN, "v", 2),
    # One group on two platforms, and a group whose name starts with another's.
    (4, f"v0-rust-fuzz-Linux-X64-{A}-fuzz-Linux-x64-1-1", MAIN, "v", 1),
    (5, f"v0-rust-fuzz-macOS-ARM64-{A}-fuzz-Darwin-arm64-1-1", MAIN, "v", 2),
    (6, f"v0-rust-fuzz-extra-Linux-X64-{A}-fuzz-extra-Linux-x64-1-1", MAIN, "v", 3),
    # A newer entry that saved other paths, and a newer entry on another ref.
    (7, f"v0-rust-wasm32-Linux-X64-{A}-wasm32-Linux-x64-1-1", MAIN, "v", 1),
    (8, f"v0-rust-wasm32-Linux-X64-{B}-wasm32-Linux-x64-1-1", MAIN, "w", 2),
    (9, f"v0-rust-wasm32-Linux-X64-{B}-wasm32-Linux-x64-1-1", "refs/pull/1/merge", "v", 3),
    # Two generations of one Swift package's build, and one of another's.
    (16, f"swift-build-v1-package-macOS-ARM64-20261201.1-{LONG_A}", MAIN, "v", 1),
    (17, f"swift-build-v1-package-macOS-ARM64-20261208.1-{LONG_A}", MAIN, "v", 2),
    (18, f"swift-build-v1-parity-runner-macOS-ARM64-20261201.1-{LONG_A}", MAIN, "v", 1),
    # Two copies of the repository, the older one with the longer number.
    (19, "job-start-10000", MAIN, "v", 1),
    (20, "job-start-9999", MAIN, "v", 2),
    # Keys the script leaves alone.
    (10, f"bridge-artifact-v1-xcframework-macOS-ARM64-{LONG_A}-{LONG_A}", MAIN, "v", 1),
    (11, f"bridge-artifact-v1-xcframework-macOS-ARM64-{LONG_B}-{LONG_A}", MAIN, "v", 2),
    (12, "gradle-dependencies-v1-" + A, MAIN, "v", 1),
    (13, "gradle-dependencies-v1-" + B, MAIN, "v", 2),
    (14, "corpus-parser-1", MAIN, "v", 1),
    (15, "corpus-parser-2", MAIN, "v", 2),
]
# 100 unjudged entries first, so every judged entry is on the second page.
rows = [(1000 + n, f"corpus-other-{n}", MAIN, "v", 1) for n in range(100)] + rows
json.dump(
    [
        {"id": i, "key": k, "ref": r, "version": v, "size_in_bytes": 1000000,
         "created_at": f"2026-12-{d:02d}T00:00:00.000000Z"}
        for i, k, r, v, d in rows
    ],
    open(sys.argv[1], "w"),
)
PY

FAILED=0
expect() { # expect <name> <want exit> <want deleted ids> <script arguments>...
  local name="$1" want_exit="$2" want="$3" got_exit=0 got
  shift 3
  : > "$WORK/deleted"
  PATH="$WORK/bin:$PATH" STUB_WORK="$WORK" GITHUB_REPOSITORY=o/r \
    python3.12 "$ROOT/scripts/prune-superseded-caches.py" "$@" > "$WORK/log" 2>&1 || got_exit=$?
  got="$(sort -n "$WORK/deleted" | paste -sd ' ' -)"
  if [ "$got_exit" = "$want_exit" ] && [ "$got" = "$want" ]; then
    echo "  ok    $name"
  else
    echo "  FAIL  $name: exit $got_exit, deleted '$got'"
    cat "$WORK/log"
    FAILED=1
  fi
}

expect "deletes each replaced entry and no other" 0 "1 3 16 19" --delete
expect "deletes nothing without --delete" 0 ""
STUB_REFUSE=1 STUB_STATUS=404 expect "passes over an entry GitHub evicted" 0 "1 3 16 19" --delete
STUB_REFUSE=1 STUB_STATUS=403 expect "fails on a refused delete, after the others" 1 "1 3 16 19" --delete

exit "$FAILED"
