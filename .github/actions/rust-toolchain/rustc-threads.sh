#!/bin/sh
# The program cargo runs in place of rustc and clippy-driver in a workflow that sets
# CI_RUSTC_THREADS; `use-rustc-threads.sh` beside this file makes it so. It takes the
# compiler and its arguments.
#
# rustc parses, type-checks and borrow-checks a crate on one thread unless `-Zthreads`
# gives it more, and our crates form a chain in which little else can compile meanwhile.
# On 4 cores, rustc 1.98.0 and 4 threads, an edit to scp-protocol rebuilt that crate's
# unit tests in 47 s instead of 64 s and ran clippy over it in 30 s instead of 46 s.
#
# `-Z` needs RUSTC_BOOTSTRAP=1 on a stable compiler, which would also let a crate enable a
# feature that stable refuses everywhere else. `-Zallow-features=` with an empty list
# refuses every one, so a crate that compiles here compiles without this script.
#
# Only a crate of this checkout gets the threads. Crates cargo downloaded compile many at
# once already, come out of a cache in most runs, and may name features themselves. Cargo
# hashes neither this program nor its effect into a unit's fingerprint, so a unit compiled
# with it and one compiled without it stand in for each other.
compiler=$1
shift
case "${CARGO_MANIFEST_DIR:-}" in
    "$GITHUB_WORKSPACE" | "$GITHUB_WORKSPACE"/*)
        RUSTC_BOOTSTRAP=1 exec "$compiler" "$@" "-Zthreads=$CI_RUSTC_THREADS" -Zallow-features=
        ;;
esac
exec "$compiler" "$@"
