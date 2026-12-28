#!/usr/bin/env bash
# Compiles tests for Apple silicon on Linux x64, for a Mac to run.
#
#   scripts/macos-tests.sh -p PACKAGE [--features FEATURES]
#
# With MACOS_TESTS set, the test programs also go into that file, which
# `cargo-nextest nextest run --archive-file` runs on a Mac that has no Rust toolchain.
#
# The compile needs no Mac (scripts/apple-cross/), takes half as long here, and Linux runners
# start at once where macOS runners queue.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=apple-cross/env.sh
source scripts/apple-cross/env.sh
export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="$PWD/scripts/apple-cross/link"
if [[ -n ${MACOS_TESTS:-} ]]; then
    cargo nextest archive --target aarch64-apple-darwin "$@" --archive-file "$MACOS_TESTS" --archive-format tar-zst
else
    cargo test --no-run --target aarch64-apple-darwin "$@"
fi
