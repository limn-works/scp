#!/usr/bin/env bash
# Runs scripts/publish-swift-package.sh against a local bare repository standing in
# for limn-works/scp-swift.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
FAILED=0
CHECKSUM="$(printf '%064d' 7)"

check() { # check <name> <command>...
  local name="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "  ok    $name"
  else
    echo "  FAIL  $name"
    FAILED=1
  fi
}

publish() { # publish <version> <checksum> <archive>, from a fresh clone
  rm -rf "$WORK/mirror"
  git clone -q "$WORK/remote.git" "$WORK/mirror"
  (cd "$WORK/mirror" && VERSION="$1" CHECKSUM="$2" bash "$ROOT/scripts/publish-swift-package.sh" "$3") >"$WORK/log" 2>&1
}
refuses() { # refuses <expected message> <publish arguments>...
  local message="$1" before after
  shift
  before="$(git -C "$WORK/remote.git" for-each-ref)"
  if publish "$@"; then return 1; fi
  after="$(git -C "$WORK/remote.git" for-each-ref)"
  [ "$before" = "$after" ] && grep -qF -- "$message" "$WORK/log"
}
published() { git -C "$WORK/remote.git" show "$1"; }
holds() { published "$1" | grep -F -- "$2" >/dev/null; }
no_file() { ! published "$1"; }

git init -q --bare -b main "$WORK/remote.git"
git clone -q "$WORK/remote.git" "$WORK/seed" 2>/dev/null
echo old >"$WORK/seed/stale.txt"
git -C "$WORK/seed" add .
git -C "$WORK/seed" -c user.name=t -c user.email=t@example.com commit -qm seed
git -C "$WORK/seed" push -q origin HEAD:main

mkdir -p "$WORK/src/SCP/Internal" "$WORK/empty/SCP"
echo "// scp" >"$WORK/src/SCP/Scp.swift"
echo "// bindings" >"$WORK/src/SCP/Internal/ScpBindings.swift"
echo "// header" >"$WORK/src/SCP/Internal/scpFFI.h"
tar -czf "$WORK/src.tar.gz" -C "$WORK/src" SCP
tar -czf "$WORK/empty.tar.gz" -C "$WORK/empty" SCP

check "a release is published" publish 1.2.3 "$CHECKSUM" "$WORK/src.tar.gz"
check "the manifest names the release zip" holds 1.2.3:Package.swift \
  'url: "https://github.com/limn-works/scp/releases/download/scp-core@1.2.3/ScpFFI-1.2.3.xcframework.zip"'
check "the manifest names the checksum" holds 1.2.3:Package.swift "checksum: \"$CHECKSUM\""
check "the license is the Apache grant" holds 1.2.3:LICENSE "Apache License"
check "the generated bindings are published" published main:Sources/SCP/Internal/ScpBindings.swift
check "the C header is left out" no_file main:Sources/SCP/Internal/scpFFI.h
check "a file of the previous release is removed" no_file main:stale.txt
check "a second release is published" publish 1.2.4 "$CHECKSUM" "$WORK/src.tar.gz"
check "a published version is refused" refuses "already has the tag 1.2.3" 1.2.3 "$CHECKSUM" "$WORK/src.tar.gz"
check "an empty checksum is refused" refuses "not a SHA-256" 1.2.5 "" "$WORK/src.tar.gz"
check "an archive without the sources is refused" refuses "holds no Sources/SCP/Scp.swift" 1.2.5 "$CHECKSUM" "$WORK/empty.tar.gz"
exit "$FAILED"
