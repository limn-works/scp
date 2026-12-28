#!/usr/bin/env bash
# Runs the cases for scripts/ci-prose-tests.py, which the rust-test-prose-* jobs of ci.yml
# run to test a prose change with programs `main` compiled.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

PYTHON="python3"
command -v python3.12 >/dev/null 2>&1 && PYTHON="python3.12"

exec "$PYTHON" -m unittest -v scripts/tests/ci-prose-tests/test_ci_prose_tests.py
