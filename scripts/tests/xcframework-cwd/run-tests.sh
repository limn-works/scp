#!/usr/bin/env bash
# Cases for the working directory of every cargo command in bindings/swift/build-xcframework.sh
# and scripts/generate-uniffi-kotlin.sh, the two scripts that build the UniFFI library.
#
# THE CRITERION: every cargo command each script runs has the repository root as its working
# directory, whatever directory the script was started from. rustup picks the toolchain from
# the `rust-toolchain.toml` it finds by searching upward from the working directory, and cargo
# finds `.cargo/config.toml` the same way, so a cargo command run from outside the checkout
# builds with the toolchain and configuration of the directory it started in.
#
# Each case copies the real script to its own path under `<tmp>/repo/` and runs it from
# `<tmp>/elsewhere`, a directory outside that tree. `cargo`, `rustup`, `xcodebuild`, `lipo`
# and `uname` are stubs on PATH. The cargo stub records its subcommand and `pwd -P`, and
# writes the files the script expects each subcommand to produce. Each case then compares
# every recorded working directory with `<tmp>/repo`.
#
# scripts/generate-uniffi-kotlin.sh generates through scripts/uniffi-bindgen.sh, so its
# cases also copy that script and the two lock files it compares into `<tmp>/repo`. The
# cargo stub honours `--target-dir` and writes there a uniffi-bindgen stub that records
# `pwd -P` and writes the `scp.kt` the script requires. Those cases also fail unless that
# tool ran exactly once and the bindings file exists, so a script that stops before
# generating cannot pass.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
PASSED=0
FAILED=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
WORK="$(cd "$WORK" && pwd -P)"

STUBS="$WORK/bin"
LOG="$WORK/cargo.log"
TOOL_LOG="$WORK/tool.log"
TARGET="$WORK/target"
mkdir -p "$STUBS"

cat > "$STUBS/cargo" <<STUB
#!/usr/bin/env bash
echo "\$1 \$(pwd -P)" >> "$LOG"
case "\$1" in
  metadata)
    printf '{"packages":[],"target_directory":"%s","version":1}\n' "$TARGET"
    ;;
  build | rustc)
    target=""; profile=debug; target_dir="$TARGET"
    while [ "\$#" -gt 0 ]; do
      case "\$1" in
        --target) target="\$2"; shift ;;
        --target-dir) target_dir="\$2"; shift ;;
        --profile) profile="\$2"; shift ;;
        --release) profile=release ;;
      esac
      shift
    done
    dir="\$target_dir/\$target/\$profile"
    mkdir -p "\$dir"
    touch "\$dir/libscp_ffi_uniffi.a" "\$dir/libscp_ffi_uniffi.dylib"
    cat > "\$dir/uniffi-bindgen" <<'TOOL'
#!/usr/bin/env bash
pwd -P >> "$TOOL_LOG"
out=""
while [ "\$#" -gt 0 ]; do
  if [ "\$1" = --out-dir ]; then out="\$2"; fi
  shift
done
if [ -n "\$out" ]; then
  mkdir -p "\$out/uniffi/scp"
  echo "package uniffi.scp" > "\$out/uniffi/scp/scp.kt"
  echo "import Foundation" > "\$out/scp.swift"
  touch "\$out/scpFFI.h" "\$out/scpFFI.modulemap"
fi
exit 0
TOOL
    chmod +x "\$dir/uniffi-bindgen"
    ;;
  run)
    out=""
    while [ "\$#" -gt 0 ]; do
      if [ "\$1" = --out-dir ]; then out="\$2"; fi
      shift
    done
    mkdir -p "\$out"
    touch "\$out/scp_ffi_uniffi.swift" "\$out/scp_ffi_uniffiFFI.h" "\$out/scp_ffi_uniffiFFI.modulemap"
    ;;
esac
exit 0
STUB

cat > "$STUBS/rustup" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin
STUB

cat > "$STUBS/xcodebuild" <<'STUB'
#!/usr/bin/env bash
while [ "$#" -gt 0 ]; do
  if [ "$1" = -output ]; then mkdir -p "$2"; fi
  shift
done
STUB

cat > "$STUBS/lipo" <<'STUB'
#!/usr/bin/env bash
while [ "$#" -gt 0 ]; do
  if [ "$1" = -output ]; then touch "$2"; fi
  shift
done
STUB

cat > "$STUBS/uname" <<'STUB'
#!/usr/bin/env bash
case "${1:-}" in
  -m) echo "${STUB_MACHINE:-arm64}" ;;
  *) echo "${STUB_SYSTEM:-Darwin}" ;;
esac
STUB

chmod +x "$STUBS"/*
export PATH="$STUBS:$PATH"

# The files scripts/uniffi-bindgen.sh reads besides itself: the two locks it compares.
BINDGEN_FILES=(scripts/uniffi-bindgen.sh Cargo.lock tools/uniffi-bindgen/Cargo.lock)
KOTLIN_BINDINGS=bindings/kotlin/scp-kt/src/main/kotlin/works/limn/scp/internal/uniffi/scp/scp.kt
SWIFT_BINDINGS=bindings/swift/Sources/SCP/Internal/ScpBindings.swift

# run_case <name> <script path relative to the repository root> [script arguments...]
run_case() {
    local name="$1" script="$2"
    shift 2
    local repo="$WORK/repo"
    rm -rf "$repo" "$WORK/elsewhere" "$TARGET"
    mkdir -p "$repo/$(dirname "$script")" "$repo/crates/scp-ffi/uniffi" "$WORK/elsewhere"
    cp "$REPO_ROOT/$script" "$repo/$script"
    # On Linux build-xcframework.sh generates through scripts/uniffi-bindgen.sh too, in two
    # calls: one builds the tool beside the library.
    local generates=false file bindings="$KOTLIN_BINDINGS" tool_runs=1
    if [ "${STUB_SYSTEM:-}" = Linux ]; then
        bindings="$SWIFT_BINDINGS"
        tool_runs=2
        mkdir -p "$repo/scripts/apple-cross" "$repo/$(dirname "$SWIFT_BINDINGS")"
        cp "$REPO_ROOT/scripts/apple-cross/env.sh" "$repo/scripts/apple-cross/env.sh"
    fi
    if [ "$script" = "$KOTLIN" ] || [ "$tool_runs" -eq 2 ]; then
        generates=true
        for file in "${BINDGEN_FILES[@]}"; do
            mkdir -p "$repo/$(dirname "$file")"
            cp "$REPO_ROOT/$file" "$repo/$file"
        done
    fi
    : > "$LOG"
    : > "$TOOL_LOG"

    local out
    if ! out="$(cd "$WORK/elsewhere" && bash "$repo/$script" "$@" 2>&1)"; then
        echo "FAIL $name: the script exited non-zero"
        awk '{ print "    " $0 }' <<< "$out"
        FAILED=$((FAILED + 1))
        return
    fi

    local calls wrong
    calls="$(wc -l < "$LOG" | tr -d ' ')"
    wrong="$(awk -v root="$repo" '$2 != root' "$LOG")"
    if [ "$calls" -eq 0 ]; then
        echo "FAIL $name: the script ran no cargo command"
        FAILED=$((FAILED + 1))
    elif [ "$generates" = true ] && [ "$(wc -l < "$TOOL_LOG" | tr -d ' ')" -ne "$tool_runs" ]; then
        echo "FAIL $name: scripts/uniffi-bindgen.sh's tool ran $(wc -l < "$TOOL_LOG" | tr -d ' ') times, not $tool_runs"
        FAILED=$((FAILED + 1))
    elif [ "$generates" = true ] && [ ! -s "$repo/$bindings" ]; then
        echo "FAIL $name: no $bindings was written"
        FAILED=$((FAILED + 1))
    elif [ -n "$wrong" ]; then
        echo "FAIL $name: cargo ran outside the repository root $repo:"
        awk '{ print "    " $0 }' <<< "$wrong"
        FAILED=$((FAILED + 1))
    else
        echo "ok   $name ($calls cargo commands, all from the repository root)"
        PASSED=$((PASSED + 1))
    fi
}

XCFRAMEWORK=bindings/swift/build-xcframework.sh
KOTLIN=scripts/generate-uniffi-kotlin.sh
run_case "xcframework dev build started outside the checkout" "$XCFRAMEWORK" --dev
run_case "xcframework full build started outside the checkout" "$XCFRAMEWORK"
STUB_SYSTEM=Linux STUB_MACHINE=x86_64 \
    run_case "xcframework dev build on Linux started outside the checkout" "$XCFRAMEWORK" --dev
run_case "kotlin bindings debug build started outside the checkout" "$KOTLIN"
run_case "kotlin bindings release build started outside the checkout" "$KOTLIN" --release

echo "$PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
