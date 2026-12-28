#!/usr/bin/env bash
# build-xcframework.sh — Build ScpFFI.xcframework for Apple platforms
#
# Compiles the scp-ffi-uniffi Rust crate for all Apple targets, creates fat
# libraries for simulator and macOS via lipo, and packages everything into an
# XCFramework for SPM distribution. Headers and Swift bindings are generated
# automatically via uniffi-bindgen — no manual prerequisites.
#
# Provenance: SCP-103, .docs/scaffold/swift.md § "XCFramework Build",
#             .docs/adrs/phase-5.md § ADR-026
#
# Usage:
#   ./build-xcframework.sh            # Full build (iOS + macOS)
#   ./build-xcframework.sh --dev      # macOS-only build (fast local testing)
#   ./build-xcframework.sh --clean    # Remove artifacts and rebuild
#   ./build-xcframework.sh --dev --profile ci-bridge
#                                     # Build under the named cargo profile
#                                     # (default: release). The CI producer job
#                                     # `xcframework` passes `ci-bridge`, the
#                                     # test-bridge profile the root Cargo.toml
#                                     # defines; every other caller keeps release.
#
# On Linux x64 only `--dev` works. It compiles the static library alone, with
# `scripts/apple-cross/` standing in for Apple's C compiler, and CI's Swift jobs link it on
# a Mac. A Linux runner starts at once where macOS runners queue, and compiles this in
# less time. The full build ships, so it runs on a Mac.
#
# Prerequisites:
#   - Rust toolchain with Apple targets (auto-installed if missing)
#   - Xcode command-line outlets (xcodebuild, lipo)

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Repository root (two levels up from bindings/swift/)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Every cargo command below runs from the repository root. rustup picks the
# toolchain from the `rust-toolchain.toml` it finds by searching upward from the
# working directory, and cargo finds `.cargo/config.toml` the same way; neither reads
# `--manifest-path`. A run started outside the checkout would otherwise build with the
# toolchain and configuration of the directory it started in.
# `scripts/tests/xcframework-cwd/run-tests.sh` holds this.
cd "$REPO_ROOT"

# Rust crate that produces the static library
FFI_CRATE_DIR="$REPO_ROOT/crates/scp-ffi/uniffi"
FFI_LIB_NAME="libscp_ffi_uniffi.a"

# Apple targets
TARGET_IOS="aarch64-apple-ios"
TARGET_IOS_SIM_ARM="aarch64-apple-ios-sim"
TARGET_IOS_SIM_X86="x86_64-apple-ios"
TARGET_MACOS_ARM="aarch64-apple-darwin"
TARGET_MACOS_X86="x86_64-apple-darwin"

# Output paths
BUILD_DIR="$SCRIPT_DIR/.build-xcframework"
XCFRAMEWORK_OUTPUT="$SCRIPT_DIR/ScpFFI.xcframework"

# Header and bindings output directories
HEADER_DIR="$SCRIPT_DIR/Headers"
MODULE_MAP="$HEADER_DIR/module.modulemap"
BINDINGS_DIR="$SCRIPT_DIR/Sources/SCP/Internal"

# UniFFI generation intermediate directory
UNIFFI_OUT_DIR="$BUILD_DIR/uniffi-out"

# ---------------------------------------------------------------------------
# Parse flags
# ---------------------------------------------------------------------------

DEV_MODE=false
CARGO_PROFILE=release
USAGE="Usage: $0 [--dev] [--clean] [--profile <cargo-profile>]"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dev)
            DEV_MODE=true
            ;;
        --clean)
            # --clean is handled implicitly (we always clean before building)
            ;;
        --profile)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "--profile needs a cargo profile name" >&2
                echo "$USAGE" >&2
                exit 1
            fi
            CARGO_PROFILE="$2"
            shift
            ;;
        *)
            echo "Unknown flag: $1" >&2
            echo "$USAGE" >&2
            exit 1
            ;;
    esac
    shift
done

# The directory cargo writes a profile's output into: the profile's own name,
# except `dev` and `test`, which write `debug`, and `bench`, which writes
# `release` (Cargo reference, Profiles).
case "$CARGO_PROFILE" in
    dev|test) PROFILE_DIR=debug ;;
    bench) PROFILE_DIR=release ;;
    *) PROFILE_DIR="$CARGO_PROFILE" ;;
esac

# Set targets based on mode
if [ "$DEV_MODE" = true ]; then
    ALL_TARGETS=("$TARGET_MACOS_ARM")
    log_mode="dev (macOS arm64 only)"
    # Dev builds enable the testing feature (which now gates the in-memory
    # custody arm) for the cross-bridge parity harness (ADR-046). Production
    # builds (iOS XCFramework, Android .aar) MUST NOT enable it.
    # See GitHub issue #88.
    EXTRA_FEATURES="--features testing"
else
    EXTRA_FEATURES=""
    ALL_TARGETS=(
        "$TARGET_IOS"
        "$TARGET_IOS_SIM_ARM"
        "$TARGET_IOS_SIM_X86"
        "$TARGET_MACOS_ARM"
        "$TARGET_MACOS_X86"
    )
    log_mode="release (all Apple targets)"
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

log() {
    echo "==> $*"
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Clean previous artifacts (idempotent rebuild)
# ---------------------------------------------------------------------------

log "Build mode: $log_mode, cargo profile: $CARGO_PROFILE"
log "Cleaning previous build artifacts"
rm -rf "$XCFRAMEWORK_OUTPUT"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
mkdir -p "$UNIFFI_OUT_DIR"
mkdir -p "$HEADER_DIR"
mkdir -p "$BINDINGS_DIR"

# ---------------------------------------------------------------------------
# Verify prerequisites
# ---------------------------------------------------------------------------

command -v cargo >/dev/null 2>&1 || die "cargo not found. Install the Rust toolchain."
ON_MAC=true
if [ "$(uname -s)" = Darwin ]; then
    command -v xcodebuild >/dev/null 2>&1 || die "xcodebuild not found. Install Xcode command-line outlets."
    command -v lipo >/dev/null 2>&1 || die "lipo not found. Install Xcode command-line outlets."
elif [ "$DEV_MODE" = true ] && [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ]; then
    ON_MAC=false
    export CC_aarch64_apple_darwin="$REPO_ROOT/scripts/apple-cross/cc"
    export AR_aarch64_apple_darwin="$REPO_ROOT/scripts/apple-cross/ar"
    # The cc crate asks xcrun for this path unless it is set. zig brings its own headers.
    export SDKROOT="$REPO_ROOT/scripts/apple-cross"
    # The build script of libsqlite3-sys picks CommonCrypto only on a Mac, so this names it.
    # The second flag leaves out the copy of SQLCipher's log that goes to os_log.
    export CFLAGS_aarch64_apple_darwin="-DSQLCIPHER_CRYPTO_CC -DSQLCIPHER_OMIT_LOG_DEVICE"
else
    die "the full build needs a Mac, and --dev a Mac or Linux x64"
fi

# Cargo target directory. Cargo resolves it from `CARGO_TARGET_DIR`, then
# `build.target-dir` in any `.cargo/config.toml` it reads, then `<workspace>/target`,
# so this script asks cargo instead of assuming `$REPO_ROOT/target`: a machine whose
# `~/.cargo/config.toml` points every worktree at one shared directory builds the
# libraries outside this checkout. `cargo metadata --no-deps` compiles nothing.
TARGET_DIR=$(cargo metadata --manifest-path "$FFI_CRATE_DIR/Cargo.toml" --format-version 1 --no-deps \
    | sed -nE 's/.*"target_directory":"([^"]*)".*/\1/p')
[ -n "$TARGET_DIR" ] || die "cargo metadata named no target directory for $FFI_CRATE_DIR"

# Verify all Rust targets are installed
for target in "${ALL_TARGETS[@]}"; do
    if ! rustup target list --installed | grep -q "^${target}$"; then
        log "Installing missing Rust target: $target"
        rustup target add "$target"
    fi
done

# ---------------------------------------------------------------------------
# Step 1: Build host dylib for uniffi-bindgen code generation
# ---------------------------------------------------------------------------

if [ "$ON_MAC" = true ]; then
    log "Building host dylib for uniffi-bindgen (aarch64-apple-darwin)"
    # shellcheck disable=SC2086
    cargo build \
        --profile "$CARGO_PROFILE" \
        --target "$TARGET_MACOS_ARM" \
        --manifest-path "$FFI_CRATE_DIR/Cargo.toml" \
        $EXTRA_FEATURES

    BINDGEN_LIBRARY="$TARGET_DIR/$TARGET_MACOS_ARM/$PROFILE_DIR/libscp_ffi_uniffi.dylib"
else
    # A dylib would need Apple's linker. uniffi-bindgen reads the same metadata from the
    # static library, and its own small workspace builds beside this one.
    log "Building the static library (aarch64-apple-darwin, on Linux)"
    TOOL_LOG="$(mktemp)"
    scripts/uniffi-bindgen.sh --version > "$TOOL_LOG" 2>&1 &
    TOOL_BUILD=$!
    # shellcheck disable=SC2086
    cargo rustc \
        --profile "$CARGO_PROFILE" \
        --target "$TARGET_MACOS_ARM" \
        --manifest-path "$FFI_CRATE_DIR/Cargo.toml" \
        --lib --crate-type staticlib \
        $EXTRA_FEATURES
    if ! wait "$TOOL_BUILD"; then
        cat "$TOOL_LOG" >&2
        die "scripts/uniffi-bindgen.sh did not build"
    fi
    rm -f "$TOOL_LOG"

    BINDGEN_LIBRARY="$TARGET_DIR/$TARGET_MACOS_ARM/$PROFILE_DIR/$FFI_LIB_NAME"
fi
if [ ! -f "$BINDGEN_LIBRARY" ]; then
    die "Library for uniffi-bindgen not found at $BINDGEN_LIBRARY"
fi

# ---------------------------------------------------------------------------
# Step 2: Generate Swift bindings and C header via uniffi-bindgen
# ---------------------------------------------------------------------------

log "Generating Swift bindings and C header via uniffi-bindgen"

# Build the bindgen binary out of the artifacts step 1 just produced, wherever the
# machine can execute what that step built.
#
# Cargo keys its artifact directory on the profile and on whether the command passes
# `--target`, and it shares nothing across two directories. Step 1 compiles this crate
# and its ~650 dependencies under `$CARGO_PROFILE` into
# `target/aarch64-apple-darwin/$PROFILE_DIR`. A `cargo run` that passes neither flag compiles
# the same crate graph a second time, under the dev profile, into `target/debug`.
# Measured on CI run 34724307976: step 1 took 13m45s and this command took a further
# 6m02s, of which the bindgen binary itself is a few seconds of the total.
#
# `cargo run` executes what it builds, so this holds only where the host runs the triple
# step 1 named. On an Intel Mac it does not, and the flags stay empty there: the command
# builds a host binary as before, and the dev XCFramework it goes on to produce is
# arm64-only on either machine.
# Written as a word-split string rather than an array because macOS ships bash 3.2,
# where `"${empty[@]}"` under `set -u` aborts the script.
BINDGEN_PROFILE_FLAGS=""
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ]; then
    BINDGEN_PROFILE_FLAGS="--profile $CARGO_PROFILE --target $TARGET_MACOS_ARM"
fi

#
# `--no-format`: without it uniffi-bindgen runs `xcrun swift-format <file>`, which prints
# the formatted source to a pipe nothing reads and leaves the file as it was. That took
# 7 s for the 24,000 generated lines.
if [ "$ON_MAC" = true ]; then
    # shellcheck disable=SC2086
    cargo run \
        $BINDGEN_PROFILE_FLAGS \
        -p scp-ffi-uniffi \
        --bin uniffi-bindgen \
        $EXTRA_FEATURES \
        -- generate \
        --library "$BINDGEN_LIBRARY" \
        --language swift \
        --no-format \
        --out-dir "$UNIFFI_OUT_DIR"
else
    scripts/uniffi-bindgen.sh generate \
        --library "$BINDGEN_LIBRARY" \
        --language swift \
        --no-format \
        --out-dir "$UNIFFI_OUT_DIR"
fi

# UniFFI generates files named after the crate: scp_ffi_uniffi.swift,
# scp_ffi_uniffiFFI.h, scp_ffi_uniffiFFI.modulemap. Rename to match
# project conventions: ScpBindings.swift, ScpFFI.h.
GENERATED_SWIFT=$(find "$UNIFFI_OUT_DIR" -name "*.swift" -type f | head -1)
GENERATED_HEADER=$(find "$UNIFFI_OUT_DIR" -name "*FFI.h" -type f | head -1)
GENERATED_MODULEMAP=$(find "$UNIFFI_OUT_DIR" -name "*.modulemap" -type f | head -1)

if [ -z "$GENERATED_SWIFT" ]; then
    die "uniffi-bindgen did not generate any .swift files"
fi
if [ -z "$GENERATED_HEADER" ]; then
    die "uniffi-bindgen did not generate any FFI.h header"
fi

log "Copying generated bindings"
cp "$GENERATED_SWIFT" "$BINDINGS_DIR/ScpBindings.swift"
cp "$GENERATED_HEADER" "$HEADER_DIR/ScpFFI.h"

# Generate module map for the XCFramework header
log "Generating module.modulemap"
# Use uniffi-bindgen's generated modulemap if available (it knows the
# correct module name), otherwise generate one matching the crate's
# FFI module name (scpFFI — derived from scp_ffi_uniffi by UniFFI).
if [ -n "$GENERATED_MODULEMAP" ] && [ -f "$GENERATED_MODULEMAP" ]; then
    cp "$GENERATED_MODULEMAP" "$MODULE_MAP"
else
    cat > "$MODULE_MAP" <<'MODULEMAP'
module scpFFI {
    umbrella header "ScpFFI.h"
    export *
    module * { export * }
}
MODULEMAP
fi

log "Generated: $BINDINGS_DIR/ScpBindings.swift"
log "Generated: $HEADER_DIR/ScpFFI.h"
log "Generated: $MODULE_MAP"

# ---------------------------------------------------------------------------
# Step 3: Compile Rust for all Apple targets
# ---------------------------------------------------------------------------

log "Compiling scp-ffi-uniffi for ${#ALL_TARGETS[@]} target(s)"

for target in "${ALL_TARGETS[@]}"; do
    # Skip if already built (host target in step 1)
    if [ "$target" = "$TARGET_MACOS_ARM" ]; then
        log "  $target (already built)"
        continue
    fi
    log "  Building for $target"
    # shellcheck disable=SC2086
    cargo build \
        --profile "$CARGO_PROFILE" \
        --target "$target" \
        --manifest-path "$FFI_CRATE_DIR/Cargo.toml" \
        $EXTRA_FEATURES
done

# ---------------------------------------------------------------------------
# Step 4: Verify static libraries exist
# ---------------------------------------------------------------------------

for target in "${ALL_TARGETS[@]}"; do
    lib_path="$TARGET_DIR/$target/$PROFILE_DIR/$FFI_LIB_NAME"
    if [ ! -f "$lib_path" ]; then
        die "Static library not found at $lib_path"
    fi
done

# ---------------------------------------------------------------------------
# Step 5: Create XCFramework
# ---------------------------------------------------------------------------

if [ "$DEV_MODE" = true ]; then
    # Dev mode: single-slice XCFramework with just macOS arm64, laid out here byte for
    # byte as `xcodebuild -create-xcframework -library ... -headers ...` lays it out,
    # which takes 5 s to start. The full build below runs xcodebuild itself.
    log "Creating dev XCFramework (macOS arm64 only)"
    DEV_SLICE="$XCFRAMEWORK_OUTPUT/macos-arm64"
    mkdir -p "$DEV_SLICE"
    cp "$TARGET_DIR/$TARGET_MACOS_ARM/$PROFILE_DIR/$FFI_LIB_NAME" "$DEV_SLICE/$FFI_LIB_NAME"
    cp -R "$HEADER_DIR" "$DEV_SLICE/Headers"
    cat > "$XCFRAMEWORK_OUTPUT/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AvailableLibraries</key>
	<array>
		<dict>
			<key>BinaryPath</key>
			<string>$FFI_LIB_NAME</string>
			<key>HeadersPath</key>
			<string>Headers</string>
			<key>LibraryIdentifier</key>
			<string>macos-arm64</string>
			<key>LibraryPath</key>
			<string>$FFI_LIB_NAME</string>
			<key>SupportedArchitectures</key>
			<array>
				<string>arm64</string>
			</array>
			<key>SupportedPlatform</key>
			<string>macos</string>
		</dict>
	</array>
	<key>CFBundlePackageType</key>
	<string>XFWK</string>
	<key>XCFrameworkFormatVersion</key>
	<string>1.0</string>
</dict>
</plist>
PLIST
else
    # Full build: create fat libraries, then three-slice XCFramework

    # iOS simulator fat library (arm64 + x86_64)
    SIM_FAT_LIB="$BUILD_DIR/libscp_ffi_uniffi_sim.a"
    log "Creating iOS simulator fat library (arm64 + x86_64)"
    lipo -create \
        "$TARGET_DIR/$TARGET_IOS_SIM_ARM/$PROFILE_DIR/$FFI_LIB_NAME" \
        "$TARGET_DIR/$TARGET_IOS_SIM_X86/$PROFILE_DIR/$FFI_LIB_NAME" \
        -output "$SIM_FAT_LIB"

    # macOS fat library (arm64 + x86_64)
    MACOS_FAT_LIB="$BUILD_DIR/libscp_ffi_uniffi_macos.a"
    log "Creating macOS fat library (arm64 + x86_64)"
    lipo -create \
        "$TARGET_DIR/$TARGET_MACOS_ARM/$PROFILE_DIR/$FFI_LIB_NAME" \
        "$TARGET_DIR/$TARGET_MACOS_X86/$PROFILE_DIR/$FFI_LIB_NAME" \
        -output "$MACOS_FAT_LIB"

    # Three-slice XCFramework:
    #   1. iOS device       — aarch64-apple-ios (single arch)
    #   2. iOS simulator    — fat (aarch64-apple-ios-sim + x86_64-apple-ios)
    #   3. macOS            — fat (aarch64-apple-darwin + x86_64-apple-darwin)
    log "Creating ScpFFI.xcframework (3 slices)"
    xcodebuild -create-xcframework \
        -library "$TARGET_DIR/$TARGET_IOS/$PROFILE_DIR/$FFI_LIB_NAME" \
        -headers "$HEADER_DIR" \
        -library "$SIM_FAT_LIB" \
        -headers "$HEADER_DIR" \
        -library "$MACOS_FAT_LIB" \
        -headers "$HEADER_DIR" \
        -output "$XCFRAMEWORK_OUTPUT"
fi

# ---------------------------------------------------------------------------
# Step 6: Clean up intermediate build directory
# ---------------------------------------------------------------------------

rm -rf "$BUILD_DIR"

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

log "ScpFFI.xcframework created at $XCFRAMEWORK_OUTPUT"
log "Contents:"
ls -la "$XCFRAMEWORK_OUTPUT"
