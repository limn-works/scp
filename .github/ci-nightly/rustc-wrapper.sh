#!/bin/sh
# The compiler flags a CI test build on the nightly adds. Cargo runs this file in place of
# rustc for each workspace crate when RUSTC_WORKSPACE_WRAPPER names it, with rustc's own
# path as the first argument. Dependencies compile without it, so they stay on LLVM at the
# opt-level the dev profile gives them.
#   -Zthreads=4                   four front-end threads, one per core of the runner
#   -Zcodegen-backend=cranelift   Cranelift in place of LLVM
rustc=$1
shift
exec "$rustc" "$@" -Zthreads=4 -Zcodegen-backend=cranelift
