#!/usr/bin/env bash
# Makes cargo run `rustc-threads.pl` in place of rustc for the rest of the job, through the
# `build.rustc-wrapper` key of cargo's own home configuration. RUSTC_WRAPPER would do the
# same, but rust-cache hashes each RUST* variable into its key, and the program changes
# nothing an entry holds.
#
# CARGO_INCREMENTAL, profiles and linkers stay where they are: this file writes one key.
set -euo pipefail

wrapper="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/rustc-threads.pl"
if [[ ! ${CI_RUSTC_THREADS:-} =~ ^[1-9][0-9]*$ ]]; then
    printf '::error::CI_RUSTC_THREADS is %q, not a number of threads.\n' "${CI_RUSTC_THREADS:-}"
    exit 1
fi
if [[ ! -x $wrapper ]]; then
    printf '::error::%s is not executable.\n' "$wrapper"
    exit 1
fi
config="${CARGO_HOME:-$HOME/.cargo}/config.toml"
content=$(printf '[build]\nrustc-wrapper = "%s"' "$wrapper")
# A job that installs two toolchains runs this twice.
if [[ -e $config && $(cat "$config") != "$content" ]]; then
    printf '::error::%s already configures cargo, and this step would replace it.\n' "$config"
    exit 1
fi
mkdir -p "$(dirname "$config")"
printf '%s\n' "$content" > "$config"
printf 'rust-toolchain: our own crates compile with %s rustc threads\n' "$CI_RUSTC_THREADS"
