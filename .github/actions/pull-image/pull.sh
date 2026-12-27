#!/usr/bin/env bash
#
# Pulls the one image reference it is given, which must name a digest, with four attempts.
#
# `docker run` and `docker create` pull an absent image themselves, once, and a single reset
# connection to the registry's content host then fails the step (`read: connection reset by
# peer`, exit status 125). This script is the one retried pull every workflow step runs
# before Docker needs an image, through `.github/actions/pull-image`.
#
# FAILURES IT REPORTS, each as a `::error::` line and a non-zero exit status:
#   - an argument count other than one (status 2);
#   - a reference that does not end in `@sha256:` and 64 lowercase hex digits (status 2),
#     before any pull, because the digest is what makes a retried pull fetch the same bytes
#     as the first attempt would have;
#   - four failed pulls (status 1), after waits of 10, 20 and 30 seconds between attempts.
# scripts/tests/ci-gate/ci_gate_selftest.py runs this file with `docker` and `sleep` stubbed
# and asserts each of these.
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "::error::pull.sh takes one image reference, got $# arguments"
    exit 2
fi
image=$1
if [[ ! $image =~ ^[^[:space:]@]+@sha256:[0-9a-f]{64}$ ]]; then
    echo "::error::$image: not named by digest (\`<name>@sha256:<64 hex digits>\`); refusing to pull it"
    exit 2
fi

for attempt in 1 2 3 4; do
    if docker pull "$image"; then exit 0; fi
    echo "pulling $image failed (attempt $attempt of 4)"
    [[ $attempt == 4 ]] || sleep $((attempt * 10))
done
echo "::error::$image: every pull attempt failed"
exit 1
