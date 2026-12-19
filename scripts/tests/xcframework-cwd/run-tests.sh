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
TARGET="$WORK/target"
mkdir -p "$STUBS"

cat > "$STUBS/cargo" <<STUB
#!/usr/bin/env bash
echo "\$1 \$(pwd -P)" >> "$LOG"
case "\$1" in
  metadata)
    printf '{"packages":[],"target_directory":"%s","version":1}\n' "$TARGET"
    ;;
  build)
    target=""; profile=debug
    while [ "\$#" -gt 0 ]; do
      case "\$1" in
        --target) target="\$2"; shift ;;
        --profile) profile="\$2"; shift ;;
        --release) profile=release ;;
      esac
      shift
    done
    dir="$TARGET/\$target/\$profile"
    mkdir -p "\$dir"
    touch "\$dir/libscp_ffi_uniffi.a" "\$dir/libscp_ffi_uniffi.dylib"
    printf '#!/usr/bin/env bash\nexit 0\n' > "\$dir/uniffi-bindgen"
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
  -m) echo arm64 ;;
  *) echo Darwin ;;
esac
STUB

chmod +x "$STUBS"/*
export PATH="$STUBS:$PATH"

# run_case <name> <script path relative to the repository root> [script arguments...]
run_case() {
    local name="$1" script="$2"
    shift 2
    local repo="$WORK/repo"
    rm -rf "$repo" "$WORK/elsewhere" "$TARGET"
    mkdir -p "$repo/$(dirname "$script")" "$repo/crates/scp-ffi/uniffi" "$WORK/elsewhere"
    cp "$REPO_ROOT/$script" "$repo/$script"
    : > "$LOG"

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
run_case "kotlin bindings debug build started outside the checkout" "$KOTLIN"
run_case "kotlin bindings release build started outside the checkout" "$KOTLIN" --release

echo "$PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
