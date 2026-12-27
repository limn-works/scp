#!/usr/bin/env bash
# Regenerate the limn-works/scp-swift repository for one release, then push a commit
# and a SemVer tag. .github/workflows/release.yml job publish-spm runs it.
#
# Usage, from the root of a scp-swift checkout:
#   VERSION=<semver> CHECKSUM=<sha256 of the XCFramework zip> \
#     bash <scp checkout>/scripts/publish-swift-package.sh <swift-sources.tar.gz>
set -euo pipefail

: "${VERSION:?VERSION is not set}"
SCP_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCES="${1:?usage: publish-swift-package.sh <swift-sources.tar.gz>}"

if ! [[ "${CHECKSUM:-}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "::error::CHECKSUM is '${CHECKSUM:-}', not a SHA-256 in lowercase hex" >&2
  exit 1
fi
if [ "$(git rev-parse --show-toplevel)" = "$SCP_ROOT" ]; then
  echo "::error::run this from a scp-swift checkout, not from the scp repository" >&2
  exit 1
fi
# A published version never changes: SwiftPM resolves `from:` to its tag.
if [ -n "$(git ls-remote --tags origin "refs/tags/$VERSION")" ]; then
  echo "::error::scp-swift already has the tag $VERSION; release a new version instead" >&2
  exit 1
fi

git rm -rq --ignore-unmatch .
mkdir -p Sources
tar -xzf "$SOURCES" -C Sources
for required in Sources/SCP/Scp.swift Sources/SCP/Internal/ScpBindings.swift; do
  if [ ! -s "$required" ]; then
    echo "::error::$SOURCES holds no $required" >&2
    exit 1
  fi
done
# The C header and module map ship inside the XCFramework.
find Sources ! -type d ! \( -type f -name '*.swift' \) -delete

URL="https://github.com/limn-works/scp/releases/download/scp-core@$VERSION/ScpFFI-$VERSION.xcframework.zip"
sed -e "s|__SCP_XCFRAMEWORK_URL__|$URL|" -e "s|__SCP_XCFRAMEWORK_CHECKSUM__|$CHECKSUM|" \
  "$SCP_ROOT/bindings/swift/Package.dist.swift" > Package.swift
# LICENSING.md assigns the bindings Apache 2.0. The root LICENSE only points at files
# scp-swift does not hold.
cp "$SCP_ROOT/LICENSE-APACHE" LICENSE
cat > README.md <<README
# SCP Swift SDK

The Swift package for the Shared Context Protocol. Every release of
https://github.com/limn-works/scp regenerates this repository from \`bindings/swift\`,
so do not edit it here.

\`\`\`swift
.package(url: "https://github.com/limn-works/scp-swift", from: "$VERSION")
\`\`\`

Licensed under the Apache License, Version 2.0 (see LICENSE).
README

git config user.name "github-actions[bot]"
git config user.email "github-actions[bot]@users.noreply.github.com"
git add -A
git commit -q -m "Release $VERSION"
git tag "$VERSION"
# Both refs land or neither does, so a failed push can be run again.
git push --atomic origin HEAD:main "refs/tags/$VERSION"
