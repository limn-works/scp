#!/usr/bin/env bash
# Runs the cases for scripts/ci-tested-commit.py, which job `changes` of ci.yml runs to
# find what a pull request's own green run already tested.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

PYTHON="python3"
command -v python3.12 >/dev/null 2>&1 && PYTHON="python3.12"

exec "$PYTHON" -m unittest -v scripts/tests/ci-tested-commit/test_ci_tested_commit.py
