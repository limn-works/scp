#!/usr/bin/env bash
# Runs the cases that hold scripts/compare-toolchain-results.py to its contract.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -I test_compare.py
