#!/usr/bin/env bash
# check-release-pointer.sh — the release gate on NODE_LIST_POINTER
# (.docs/specs/09-security-model.md §9.6.4).
#
# THE CRITERION: an SDK release carries a pointer, and its literal passes
# NodeListPointer's constructor (every bootstrap rule of §9.6.3 "The record":
# 1 to MAX_BOOTSTRAP_NODES URLs in strictly ascending byte order, each written
# in its canonical form, at most MAX_NODE_URL_BYTES bytes, each host a public
# address literal, and a min_list_sequence of 1 or more). The judgement is
# Rust, `check_release` in crates/scp-protocol/src/node/pointer.rs, run by the
# binary `release_pointer_gate` over the constant this build compiled; this
# script parses no Rust source.
#
# Usage:
#   scripts/check-release-pointer.sh             judge the build's constant;
#                                                exit 1 when refused.
#   scripts/check-release-pointer.sh --self-test judge every fixture under
#                                                scripts/fixtures/release-pointer/
#                                                and exit 1 when a verdict differs
#                                                from that case's `expect`
#                                                (`accepted` or `refused`), or
#                                                when no case ran.
#
# On main before the founding ceremony sets the constant (SCP-413), the first
# form exits 1 with "refused: the build carries no NODE_LIST_POINTER", which
# is the correct verdict for a build no release may ship.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

FIXTURES="scripts/fixtures/release-pointer"

build_gate() {
    cargo build --locked --quiet -p scp-testing --bin release_pointer_gate
}

gate_binary() {
    local target_dir
    target_dir="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
    echo "$target_dir/debug/release_pointer_gate"
}

case "${1:-}" in
    "")
        build_gate
        exec "$(gate_binary)"
        ;;
    --self-test)
        build_gate
        gate="$(gate_binary)"
        ran=0
        failed=0
        for case_dir in "$FIXTURES"/*/; do
            case_name="$(basename "$case_dir")"
            expect="$(tr -d '[:space:]' < "$case_dir/expect")"
            status=0
            verdict="$("$gate" --pointer "$case_dir/pointer.json")" || status=$?
            case "$status" in
                0) got="accepted" ;;
                1) got="refused" ;;
                *)
                    echo "FAIL: $case_name: the gate exited $status (a fixture fault)"
                    failed=$((failed + 1))
                    ran=$((ran + 1))
                    continue
                    ;;
            esac
            if [[ "$got" == "$expect" ]]; then
                echo "ok: $case_name: $verdict"
            else
                echo "FAIL: $case_name: expected $expect, got $verdict"
                failed=$((failed + 1))
            fi
            ran=$((ran + 1))
        done
        if [[ "$ran" -eq 0 ]]; then
            echo "FAIL: no fixture under $FIXTURES ran"
            exit 1
        fi
        if [[ "$failed" -ne 0 ]]; then
            echo "check-release-pointer self-test: $failed of $ran cases failed"
            exit 1
        fi
        echo "check-release-pointer self-test: all $ran cases match their expect file"
        ;;
    *)
        echo "usage: $0 [--self-test]" >&2
        exit 2
        ;;
esac
