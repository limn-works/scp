#!/usr/bin/env bash
# Runs the cases for scripts/ci-date-by-content.py, which decides what a job that restored
# a Swift build compiles again.
set -euo pipefail

cd "$(dirname "$0")/../../.."

PYTHON="python3"
command -v python3.12 >/dev/null 2>&1 && PYTHON="python3.12"

exec "$PYTHON" -m unittest -v scripts/tests/ci-date-by-content/test_ci_date_by_content.py
