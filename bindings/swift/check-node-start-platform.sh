#!/usr/bin/env bash
# check-node-start-platform.sh: node start is in the macOS build of the SDK and absent
# from the iOS one (SCP-325).
#
# Usage: ./check-node-start-platform.sh macos|ios
#
# Type-checks the SDK sources for one platform together with a probe that calls
# `scp.nodeStart(config:)`. On macOS the whole set must type-check, which shows that the
# probe and the compiler invocation are sound. On iOS the one error must be that
# `nodeStart` does not exist, so the rest of the SDK type-checks there.
#
# Suite "node start is macOS-only" in Tests/SCPTests/NodeStartTests.swift runs it for both
# platforms. The two runs take about 17 s where the rest of the suite takes 7 s, so ci.yml's
# job swift-build-test starts them itself, beside the build, and skips that suite.
#
# Needs Headers/, which build-xcframework.sh writes.

set -euo pipefail

cd "$(dirname "$0")"

case "${1:-}" in
    macos) sdk=macosx target=arm64-apple-macos14.0 ;;
    ios) sdk=iphoneos target=arm64-apple-ios17.0 ;;
    *)
        echo "Usage: $0 macos|ios" >&2
        exit 2
        ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
probe="$work/NodeStartProbe.swift"
cat > "$probe" <<'SWIFT'
extension SCP {
    func nodeStartProbe(_ config: NodeStartConfig) async throws -> Node {
        try await nodeStart(config: config)
    }
}
SWIFT

fail() {
    echo "node start on $1: $2" >&2
    cat "$work/output" >&2
    exit 1
}

sources=()
while IFS= read -r file; do
    sources+=("$file")
done < <(find Sources/SCP -name '*.swift' -type f)
: > "$work/output"
[ "${#sources[@]}" -gt 10 ] || fail "$1" "the SDK sources were not found in $PWD/Sources/SCP"

# Without `-whole-module-optimization`, swiftc starts one compiler process per source file,
# and each process parses every other file again.
status=0
xcrun --sdk "$sdk" swiftc -typecheck -whole-module-optimization -target "$target" \
    -swift-version 5 -module-name SCP -I Headers "${sources[@]}" "$probe" \
    > "$work/output" 2>&1 || status=$?
grep -F ': error: ' "$work/output" > "$work/errors" || true

if [ "$1" = macos ]; then
    [ "$status" -eq 0 ] && [ ! -s "$work/errors" ] || fail "$1" "the SDK and a nodeStart call must type-check"
else
    [ "$status" -ne 0 ] || fail "$1" "a nodeStart call type-checks, and iOS must not have it"
    [ "$(wc -l < "$work/errors")" -eq 1 ] || fail "$1" "the missing nodeStart must be the only error"
    grep -F 'NodeStartProbe.swift' "$work/errors" | grep -qF "cannot find 'nodeStart' in scope" \
        || fail "$1" "the one error must be that nodeStart does not exist"
fi
echo "node start on $1: as declared"
