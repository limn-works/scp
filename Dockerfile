# Builds the `scp-relay` and `scp-node` binaries into a Debian runtime image.
#
# WHERE THE RUST VERSION COMES FROM. This file names none. `rust-toolchain.toml` — the
# one place this repository names a Rust version — is copied into the builder before any
# cargo command runs. The official `rust` image ships rustup, and rustup reads that file
# for every cargo invocation in the directory holding it, so it downloads and uses the
# pinned compiler, its components, and every target that file lists. The image's own
# preinstalled compiler decides nothing. The ASSERT-PINNED-RUSTC block below makes the
# build prove that, by comparing the compiler this image actually resolved against the
# channel in the copied-in file and failing the build when they differ.
#
# WHY THE TAG NAMES NO RUST VERSION. The image selects a Debian package baseline and a
# rustup version, not the compiler that compiles this workspace. Pinning
# `rust:1.98.0-slim-bookworm` would put a Rust version back into this file and reopen the
# two-declarations defect. The digest after the tag pins the image bytes (WHY BOTH BASE
# IMAGES COME FROM mirror.gcr.io, below); moving it moves the Debian baseline and rustup,
# never the compiler.
#
# The digest named below is the one the `rust` image of the pinned version had, so its
# preinstalled compiler is the pin and the build downloads none. After the pin moves, the
# build still resolves the new compiler, and downloads it until the digest moves too.
#
# The builder installs the pinned channel under rustup's `minimal` profile and tells
# rustup to use it in /app, so rustup does not also install the components and the twelve
# cross-compilation targets rust-toolchain.toml lists for CI and developers. They made a
# 766 MB layer that every CI build of this image downloaded, and nothing here uses them.
#
# WHY BOTH STAGES NAME bookworm. glibc is backward compatible only, so a binary the
# builder links against a newer release's glibc cannot exec against an older one, and
# the runtime container dies at startup with "version `GLIBC_2.xx' not found". The
# unsuffixed tag hides that: `rust:1.85-slim`, which this file used before the pin,
# was a bookworm image, while `rust:1.98.0-slim` is a trixie one. Move both stages
# together or neither.

# The stage scp-node's build starts from. The default puts it after scp-relay's build; CI
# passes `sources` on the runner that builds scp-node alone.
ARG NODE_BUILDER_BASE=relay-builder

# WHY BOTH BASE IMAGES COME FROM mirror.gcr.io. They are Docker Hub's official `rust` and
# `debian` images, read through Google's public mirror of Docker Hub, which serves the same
# tags at the same index digests. A pull from Docker Hub itself is anonymous on a CI runner
# and rate-limited per runner IP; on 2026-10-09 CI jobs failed on that limit (a
# `429 Too Many Requests`, and a timeout at auth.docker.io) before building anything. A
# local `docker build` reads the mirror the same way and needs no Docker Hub account.
# Each is named by digest, so BuildKit checks what it pulls against the digest and a
# moved tag cannot change the base; to move one, resolve the tag's new index digest.
# Check `verified-download` in scripts/tests/ci-gate/ci_gate_selftest.py fails a `FROM`
# without a digest.
#
# Stage 1: Toolchain — the pinned compiler and what build scripts need
FROM mirror.gcr.io/library/rust:slim-bookworm@sha256:1469a27c125cb5a3aebfa4f4e4665d935b02fb72cc093b2c974b3d740e43f157 AS toolchain
WORKDIR /app
# Build-script dependencies of `scp-relay` and `scp-node` that the slim image omits:
# `aws-lc-sys` runs cmake, `ring` runs perl, and `libsqlite3-sys` compiles SQLCipher,
# whose amalgamation includes <openssl/crypto.h> and links against libcrypto.
# cargo-fetch.sh downloads one commit of openmls with git; without git, cargo clones the
# whole repository.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake git perl pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
# Copy the pin before the first cargo command, so rustup installs the pinned compiler
# here and every stage inheriting from `toolchain` finds it already present. This layer
# rebuilds when the pin changes and at no other time.
COPY rust-toolchain.toml rust-toolchain.toml
RUN pin="$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' rust-toolchain.toml | head -n 1)"; \
    rustup toolchain install --no-self-update --profile minimal "$pin" && rustup override set "$pin"
# ASSERT-PINNED-RUSTC — every container build of this workspace carries these three lines
# verbatim, and `scripts/check-toolchain-wiring.sh` fails on one that does not. They make
# the image prove which compiler it resolved, so no reading of COPY lines has to.
RUN pin="$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' rust-toolchain.toml | head -n 1)"; \
    got="$(rustc --version | cut -d' ' -f2)"; \
    [ -n "$pin" ] && [ "$got" = "$pin" ] || { echo "image resolved rustc '$got'; rust-toolchain.toml names '$pin'" >&2; exit 1; }

# Stage 2: Seed — what an earlier build of this image compiled. Empty unless the caller
# replaces it with a named context, as CI does: cargo then finds the third-party crates and
# every crate of ours that did not change already built. scripts/ci-crate-snapshot.py
# makes one, and dates the files of the build context so that cargo rebuilds what did change.
FROM scratch AS build-seed

# Stage 3: Sources
FROM toolchain AS sources
# The release profile's opt-level, which cargo reads from this variable in every command
# below. The default is the profile's own, so an image built without the argument is the
# release build. CI passes 0: it runs neither binary, and what its build proves (the
# image assembles, both binaries compile and link on this base) holds at any level.
ARG CARGO_PROFILE_RELEASE_OPT_LEVEL=3
# Everything cargo writes goes under one directory, which is what a seed holds.
ENV CARGO_TARGET_DIR=/build CARGO_HOME=/build/cargo-home
COPY --link --from=build-seed / /build/
# The CI fetch step's own script, so a container build downloads its crates the way every
# CI job does: one `cargo fetch --locked` that retries far longer than cargo's default,
# then cargo offline for every later command. Without it, cargo downloads on demand and a
# DNS failure reaching index.crates.io fails the build mid-compile. The two files the
# script writes for a runner are throwaway files here; `ENV` below does what its
# `$GITHUB_ENV` line does in a CI job. `.dockerignore` admits this one file from
# `.github/`.
COPY .github/actions/cargo-fetch/fetch.sh /usr/local/bin/cargo-fetch.sh
COPY . .
RUN GITHUB_ENV="$(mktemp)" GITHUB_OUTPUT="$(mktemp)" bash /usr/local/bin/cargo-fetch.sh /app
ENV CARGO_NET_OFFLINE=true

# Stages 4 and 5: Builders — one binary each
#
# One package per command, so each binary compiles with its own feature set. One
# command naming both unifies their features: `scp-transport/webpush`, which only
# `scp-node` enables, would then compile into `scp-relay` too, and
# `scripts/check-shipped-feature-graph.sh` excludes that feature from `scp-relay`,
# holds every `cargo` command of this file that compiles code to exactly one
# package, and fails every other command of this file unless the gate lists its
# command word as one that starts no build or declares the command itself.
#
# Why one binary builds after the other: two builder stages that compiled at the same time
# on a 4-core CI runner took 815 s where this order took 610 s, measured on 2026-11-02,
# because rustc spreads each crate's code generation over every core. So `node-builder`
# starts from `relay-builder` by default, and CI builds each binary on its own runner.
FROM sources AS relay-builder
RUN cargo build --release --offline -p scp-relay
FROM ${NODE_BUILDER_BASE} AS node-builder
RUN cargo build --release --offline -p scp-node

# Stage 6: Runtime — minimal Debian with both binaries
#
# Both binaries link `libcrypto.so.3` dynamically, because `libsqlite3-sys` builds
# SQLCipher against OpenSSL. `libssl3` is named explicitly rather than left to arrive as
# a dependency of `ca-certificates`, which is what supplied it before.
FROM mirror.gcr.io/library/debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3 AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=relay-builder /build/release/scp-relay /usr/local/bin/scp-relay
COPY --from=node-builder /build/release/scp-node /usr/local/bin/scp-node
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/scp-relay"]
