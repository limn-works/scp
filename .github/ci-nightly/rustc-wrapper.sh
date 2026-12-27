#!/bin/bash
# The compiler flags a CI test build on the nightly adds. Cargo runs this file in place of
# rustc for each workspace crate when RUSTC_WORKSPACE_WRAPPER names it, with rustc's own
# path as the first argument. Dependencies compile without it.
#   -Zthreads=4   four front-end threads, one per core of the runner
#
# bash, and not sh: sh is dash on the runner, which drops every environment variable whose
# name is not a shell name. Cargo passes a test the path of its package's binary in
# CARGO_BIN_EXE_scp-relay, and rustc then finds no such variable.
#
# No -Zcodegen-backend=cranelift: tests of what happens when code panics fail on it, for
# example scp-mls's provider_drop_zeroizes, which aborts, and scp-identity's
# a_panic_in_the_composition_destroys_every_key (parity run 52187606276).
rustc=$1
shift
exec "$rustc" "$@" -Zthreads=4
