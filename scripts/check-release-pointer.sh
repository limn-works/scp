#!/usr/bin/env bash
# check-release-pointer.sh — the release gate on NODE_LIST_POINTER
# (.docs/specs/09-security-model.md §9.6.4).
#
# THE CRITERION: an SDK release carries a pointer, and its literal passes
# NodeListPointer's constructor (every bootstrap rule of §9.6.3 "The record",
# which the node list's own `bootstrap_urls` applies, and a min_list_sequence
# of 1 or more). The judgement is Rust, `check_release` in
# crates/scp-protocol/src/node/pointer.rs; this script parses no Rust source.
#
# It sets SCP_RELEASE_POINTER_GATE and runs the one test
# `the_build_pointer_passes_the_release_gate` in
# crates/scp-protocol/tests/release_pointer.rs, which with that variable set
# asserts that the pointer this build compiled is present and accepted. The
# fixtures under scripts/fixtures/release-pointer/ are judged by the test
# `every_fixture_gets_the_verdict_its_rule_gives` in the same file, which the
# Rust test job runs on every pull request.
#
# Exit 0 when the test ran and passed; exit 1 when it failed or when the
# filter matched no test, so a renamed test cannot pass the gate.
#
# On main before the founding ceremony sets the constant (SCP-413), the gate
# exits 1 ("the release gate refuses this build: the build carries no
# NODE_LIST_POINTER"), the correct verdict for a build no release may ship.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if [[ $# -ne 0 ]]; then
    echo "usage: $0" >&2
    exit 2
fi

TEST="the_build_pointer_passes_the_release_gate"

status=0
output="$(SCP_RELEASE_POINTER_GATE=1 cargo test --locked -p scp-protocol --test release_pointer \
    -- --exact "$TEST" 2>&1)" || status=$?
printf '%s\n' "$output"

if [[ "$status" -ne 0 ]]; then
    echo "check-release-pointer: FAIL: the release gate refuses this build's NODE_LIST_POINTER"
    exit 1
fi
if ! grep -q "test result: ok. 1 passed" <<<"$output"; then
    echo "check-release-pointer: FAIL: the filter $TEST ran no test"
    exit 1
fi
echo "check-release-pointer: NODE_LIST_POINTER is present and accepted"
