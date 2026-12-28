#!/usr/bin/env bash
# `RUSTC_WRAPPER` for the clippy run in `scripts/hooks/pre-push`: runs clippy-driver, which
# compiles the workspace members, with rustc's parallel front end.
#
# `-Zthreads` is unstable in the pinned Rust, so clippy-driver gets `RUSTC_BOOTSTRAP=1`. The
# variable is set for that one process: a build script that saw it would turn on nightly
# features in its crate. Every other rustc call runs unchanged, through the wrapper the
# caller's environment already named, if any.
if [[ "$1" == */clippy-driver && "${SCP_CLIPPY_THREADS:-4}" != 1 ]]; then
  export RUSTC_BOOTSTRAP=1
  exec "$@" "-Zthreads=${SCP_CLIPPY_THREADS:-4}"
fi
if [ -n "${SCP_OUTER_RUSTC_WRAPPER:-}" ]; then exec "$SCP_OUTER_RUSTC_WRAPPER" "$@"; fi
exec "$@"
