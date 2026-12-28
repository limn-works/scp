#!/usr/bin/env bash
#
# Cases for `.github/actions/rust-toolchain/install.sh`, the step every Rust job in
# `.github/workflows/ci.yml` runs before its first cargo command.
#
# WHAT THE STUBS REPLACE. `rustup`, `rustc` and `sleep` are stubs on PATH, so no case
# downloads a toolchain or waits out a backoff. The stub rustup fails its first
# `STUB_FAIL_INSTALLS` `toolchain install` calls with the error chain rustup printed on
# 2026-10-10 (`Connection timed out (os error 110)`, then a stack backtrace), and records
# every call it receives. The stub sleep records the seconds it was asked to wait.
#
# WHAT EACH CASE PROVES. The install retries a failed download and stops at the first
# success; it makes at least three attempts and waits 10, 20 and 40 seconds between them;
# after the last failed attempt it exits non-zero with rustup's error chain in a
# `::error::` line and sets no override; it asks rustup for the minimal profile plus only
# the components and targets it was given; it sets the override on the toolchain file's own
# directory; and it refuses, before installing anything, a missing file, a file with no
# channel, a `RUSTUP_TOOLCHAIN` in the environment, and a `RUSTUP_AUTO_INSTALL` other
# than 0 (every other case runs with it set to 0 and passes), and refuses, after installing, an
# override rustup rejected and a `rustc -V` that does not report the installed toolchain.
# After installing, it uninstalls every toolchain it did not install in this job (a
# second call shares the job's RUNNER_TEMP record), makes the first one the default, and
# fails the step when rustup refuses an uninstall. The cases at the end cover
# `rustc-threads.pl` and `use-rustc-threads.sh` beside install.sh.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
INSTALL="$REPO_ROOT/.github/actions/rust-toolchain/install.sh"

if [[ ! -f "$INSTALL" ]]; then
    echo "ERROR: $INSTALL does not exist" >&2
    exit 1
fi

TMP_PARENT=$(mktemp -d)
trap 'rm -rf "$TMP_PARENT"' EXIT

passed=0
failed=0

report() {
    local name=$1 rc=$2 detail=$3
    if [[ $rc -eq 0 ]]; then
        echo "PASS: $name"
        passed=$((passed + 1))
    else
        echo "FAIL: $name — $detail"
        failed=$((failed + 1))
    fi
}

STUB_BIN="$TMP_PARENT/bin"
mkdir -p "$STUB_BIN"

cat > "$STUB_BIN/rustup" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_STATE/calls"
case "$1 $2" in
    "toolchain install")
        count=$(( $(cat "$STUB_STATE/installs" 2>/dev/null || echo 0) + 1 ))
        echo "$count" > "$STUB_STATE/installs"
        if (( count <= ${STUB_FAIL_INSTALLS:-0} )); then
            cat >&2 <<'ERR'
info: syncing channel updates for 1.98.0-x86_64-unknown-linux-gnu
error: component download failed for cargo-x86_64-unknown-linux-gnu

Caused by:
    0: error sending request for url (https://static.rust-lang.org/dist/2026-08-20/cargo-1.98.0-x86_64-unknown-linux-gnu.tar.xz)
    1: tcp connect error
    2: Connection timed out (os error 110)

Stack backtrace:
   0: <rustup::download::DownloadError as anyhow::context::ext::StdError>::ext_context::<&str>
ERR
            exit 1
        fi
        exit 0
        ;;
    "override set")
        exit "${STUB_OVERRIDE_STATUS:-0}"
        ;;
    "run "*)
        printf '%s\n' "${STUB_TOOLCHAIN_RUSTC:-rustc 1.98.0 (88d9e12ae 2026-08-18)}"
        exit 0
        ;;
    "toolchain list")
        printf '%b' "${STUB_TOOLCHAINS:-stable-x86_64-unknown-linux-gnu (default)\n1.98.0-x86_64-unknown-linux-gnu (override)\n}"
        exit 0
        ;;
    "toolchain uninstall")
        exit "${STUB_UNINSTALL_STATUS:-0}"
        ;;
    "default "*)
        exit 0
        ;;
esac
echo "stub rustup: unexpected call: $*" >&2
exit 99
STUB

cat > "$STUB_BIN/rustc" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "${STUB_RESOLVED_RUSTC:-rustc 1.98.0 (88d9e12ae 2026-08-18)}"
STUB

cat > "$STUB_BIN/sleep" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$1" >> "$STUB_STATE/sleeps"
STUB

chmod +x "$STUB_BIN/rustup" "$STUB_BIN/rustc" "$STUB_BIN/sleep"

case_number=0
# Runs install.sh in a fresh state directory against a toolchain file in a fresh checkout
# directory. Sets OUT, RC, STATE and CHECKOUT. Extra arguments are VAR=value pairs for the
# environment of that one run.
run_install() {
    local toolchain_body=$1 components=$2 targets=$3
    shift 3
    case_number=$((case_number + 1))
    STATE="$TMP_PARENT/state-$case_number"
    CHECKOUT="$TMP_PARENT/checkout-$case_number"
    mkdir -p "$STATE" "$CHECKOUT"
    : > "$STATE/calls"
    if [[ $toolchain_body != "<absent>" ]]; then
        printf '%s\n' "$toolchain_body" > "$CHECKOUT/rust-toolchain.toml"
    fi
    OUT=$(cd "$CHECKOUT" && env -u RUSTUP_TOOLCHAIN RUSTUP_AUTO_INSTALL=0 PATH="$STUB_BIN:$PATH" STUB_STATE="$STATE" RUNNER_TEMP="$STATE" "$@" \
        bash "$INSTALL" rust-toolchain.toml "$components" "$targets" ${DIRECTORY+"$DIRECTORY"} 2>&1)
    RC=$?
}

install_calls() { command grep -c '^toolchain install ' "$STATE/calls"; }
override_calls() { command grep -c '^override set ' "$STATE/calls"; }

PIN='[toolchain]
channel = "1.98.0"
components = ["clippy", "rustfmt", "rust-analyzer"]
targets = ["wasm32-unknown-unknown", "aarch64-apple-ios"]'

# ── 1: first attempt succeeds ───────────────────────────────────────────────────────
run_install "$PIN" "clippy,rustfmt" "wasm32-unknown-unknown"
first_call=$(command grep -m1 '^toolchain install ' "$STATE/calls")
want_call="toolchain install 1.98.0 --profile minimal --no-self-update --component clippy --component rustfmt --target wasm32-unknown-unknown"
[[ $RC -eq 0 && $(install_calls) -eq 1 && ! -s $STATE/sleeps.missing ]]
report "a first attempt that succeeds exits 0 after one install" $? "rc=$RC installs=$(install_calls) out: $OUT"
[[ $first_call == "$want_call" ]]
report "the install asks for the minimal profile plus only the components and targets given" $? "called: '$first_call', wanted: '$want_call'"
override_call=$(command grep -m1 '^override set ' "$STATE/calls")
want_override="override set 1.98.0 --path $(cd "$CHECKOUT" && pwd -P)"
[[ $override_call == "$want_override" ]]
report "the override is set on the toolchain file's own directory" $? "called: '$override_call', wanted: '$want_override'"
mkdir "$TMP_PARENT/other"
DIRECTORY=$TMP_PARENT/other run_install "$PIN" "" ""
[[ $(command grep -m1 '^override set ' "$STATE/calls") == "override set 1.98.0 --path $(cd "$TMP_PARENT/other" && pwd -P)" ]]
report "a named directory gets the override instead" $? "calls: $(tr '\n' ';' < "$STATE/calls")"
[[ ! -f $STATE/sleeps ]]
report "a first attempt that succeeds waits for nothing" $? "slept: $(cat "$STATE/sleeps" 2>/dev/null | tr '\n' ' ')"

# ── 2: empty lists add no component and no target ───────────────────────────────────
run_install "$PIN" "" ""
first_call=$(command grep -m1 '^toolchain install ' "$STATE/calls")
[[ $RC -eq 0 && $first_call == "toolchain install 1.98.0 --profile minimal --no-self-update" ]]
report "empty component and target lists install the minimal profile alone" $? "rc=$RC called: '$first_call'"

# ── 3: a failed first attempt is retried and the second succeeds ───────────────────
run_install "$PIN" "" "" STUB_FAIL_INSTALLS=1
[[ $RC -eq 0 && $(install_calls) -eq 2 && $OUT == *"installed on attempt 2 of 4"* ]]
report "a failed first attempt is retried and the second attempt's success exits 0" $? "rc=$RC installs=$(install_calls) out: $OUT"
[[ $(tr '\n' ' ' < "$STATE/sleeps") == "10 " ]]
report "the retry waits 10 seconds before the second attempt" $? "slept: $(tr '\n' ' ' < "$STATE/sleeps" 2>/dev/null)"

# ── 4: three failures, success on the fourth ────────────────────────────────────────
run_install "$PIN" "" "" STUB_FAIL_INSTALLS=3
[[ $RC -eq 0 && $(install_calls) -eq 4 ]]
report "three failed attempts still end in an install on the fourth" $? "rc=$RC installs=$(install_calls) out: $OUT"
[[ $(tr '\n' ' ' < "$STATE/sleeps") == "10 20 40 " ]]
report "the waits double: 10, 20, 40 seconds" $? "slept: $(tr '\n' ' ' < "$STATE/sleeps" 2>/dev/null)"

# ── 5: every attempt fails ──────────────────────────────────────────────────────────
run_install "$PIN" "" "" STUB_FAIL_INSTALLS=99
error_line=$(command grep '^::error' <<< "$OUT")
[[ $RC -ne 0 && $(install_calls) -eq 4 ]]
report "an install that fails on every attempt exits non-zero after four attempts" $? "rc=$RC installs=$(install_calls)"
[[ $error_line == *"failed on all 4 attempts"* && $error_line == *"Connection timed out (os error 110)"* && $error_line == *"component download failed"* ]]
report "the last failure's ::error line carries rustup's error chain" $? "error line: $error_line"
[[ $error_line != *"Stack backtrace"* ]]
report "the ::error line leaves out the stack backtrace" $? "error line: $error_line"
[[ $(override_calls) -eq 0 ]]
report "an install that never succeeded sets no override" $? "calls: $(tr '\n' ';' < "$STATE/calls")"

# ── 6: refusals before any install ─────────────────────────────────────────────────
run_install "$PIN" "" "" RUSTUP_TOOLCHAIN=stable
[[ $RC -ne 0 && $(install_calls) -eq 0 && $OUT == *"RUSTUP_TOOLCHAIN=stable is set"* ]]
report "a RUSTUP_TOOLCHAIN in the environment is refused before any install" $? "rc=$RC installs=$(install_calls) out: $OUT"

for value in "" 1; do
    run_install "$PIN" "" "" "RUSTUP_AUTO_INSTALL=$value"
    [[ $RC -ne 0 && $(install_calls) -eq 0 && $OUT == *"RUSTUP_AUTO_INSTALL is '$value', not 0"* ]]
    report "RUSTUP_AUTO_INSTALL='$value' is refused before any install" $? "rc=$RC installs=$(install_calls) out: $OUT"
done

run_install "<absent>" "" ""
[[ $RC -ne 0 && $(install_calls) -eq 0 && $OUT == *"does not exist"* ]]
report "a missing toolchain file is refused before any install" $? "rc=$RC out: $OUT"

run_install '[toolchain]
components = ["clippy"]' "" ""
[[ $RC -ne 0 && $(install_calls) -eq 0 && $OUT == *"names no [toolchain] channel"* ]]
report "a toolchain file with no channel is refused before any install" $? "rc=$RC out: $OUT"

run_install "$PIN" "" "" RUST_TOOLCHAIN_RETRY_DELAY_SECONDS=soon
[[ $RC -ne 0 && $(install_calls) -eq 0 ]]
report "a retry delay that is not a whole number is refused before any install" $? "rc=$RC out: $OUT"

# ── 7: refusals after the install ──────────────────────────────────────────────────
run_install "$PIN" "" "" STUB_OVERRIDE_STATUS=1
[[ $RC -ne 0 && $OUT == *"rustup override set 1.98.0"*"failed"* ]]
report "an override rustup rejects fails the step" $? "rc=$RC out: $OUT"

run_install "$PIN" "" "" "STUB_RESOLVED_RUSTC=rustc 1.98.1 (48a229cea 2026-09-17)" "STUB_TOOLCHAIN_RUSTC=rustc 1.98.1 (48a229cea 2026-09-17)"
[[ $RC -ne 0 && $OUT == *"not version 1.98.0"* ]]
report "a rustc -V reporting another version than the numbered channel fails the step" $? "rc=$RC out: $OUT"

run_install "$PIN" "" "" "STUB_RESOLVED_RUSTC=rustc 1.98.0 (ffffffff 2026-08-18)"
[[ $RC -ne 0 && $OUT == *"something outranks the override"* ]]
report "a rustc -V that differs from the installed toolchain's own rustc fails the step" $? "rc=$RC out: $OUT"

NIGHTLY='[toolchain]
channel = "nightly-2026-09-28"'
run_install "$NIGHTLY" "" "" "STUB_RESOLVED_RUSTC=rustc 1.100.0-nightly (abc 2026-09-27)" "STUB_TOOLCHAIN_RUSTC=rustc 1.100.0-nightly (abc 2026-09-27)"
[[ $RC -eq 0 ]]
report "a dated nightly passes when rustc -V matches that toolchain's own rustc" $? "rc=$RC out: $OUT"

run_install "$NIGHTLY" "" "" "STUB_RESOLVED_RUSTC=rustc 1.98.0 (88d9e12ae 2026-08-18)" "STUB_TOOLCHAIN_RUSTC=rustc 1.100.0-nightly (abc 2026-09-27)"
[[ $RC -ne 0 ]]
report "a dated nightly fails when rustc -V answers with another toolchain" $? "rc=$RC out: $OUT"

# ── 8: the runner image's other toolchains are removed ─────────────────────────────
uninstalled() { command grep '^toolchain uninstall ' "$STATE/calls" | cut -d' ' -f3 | tr '\n' ' '; }
run_install "$PIN" "" ""
[[ $RC -eq 0 && $(uninstalled) == "stable-x86_64-unknown-linux-gnu " ]]
report "the image's stable toolchain is uninstalled and the pin is kept" $? "rc=$RC uninstalled: '$(uninstalled)' out: $OUT"
[[ $(command grep '^default ' "$STATE/calls") == "default 1.98.0" ]]
report "the pin becomes the default toolchain" $? "calls: $(tr '\n' ';' < "$STATE/calls")"

run_install "$PIN" "" "" "STUB_TOOLCHAINS=1.98.0-x86_64-unknown-linux-gnu (default)\n"
[[ $RC -eq 0 && -z $(uninstalled) ]]
report "a runner holding only the pin uninstalls nothing" $? "rc=$RC uninstalled: '$(uninstalled)'"

run_install "$PIN" "" "" "STUB_TOOLCHAINS=stable-x86_64-unknown-linux-gnu (default)\n1.98.0-x86_64-unknown-linux-gnu\n1.98.0.1-x86_64-unknown-linux-gnu\n1.98.1-x86_64-unknown-linux-gnu\n1.99.1-x86_64-unknown-linux-gnu\n"
[[ $RC -eq 0 && $(uninstalled) == "stable-x86_64-unknown-linux-gnu 1.98.0.1-x86_64-unknown-linux-gnu 1.98.1-x86_64-unknown-linux-gnu 1.99.1-x86_64-unknown-linux-gnu " ]]
report "a toolchain whose name only starts with the pin's is uninstalled" $? "rc=$RC uninstalled: '$(uninstalled)'"

# The fuzz jobs call the action twice in one job: the root pin, then the fuzz nightly.
SHARED_TEMP="$TMP_PARENT/shared-runner-temp"
mkdir -p "$SHARED_TEMP"
run_install "$PIN" "" "" RUNNER_TEMP="$SHARED_TEMP"
run_install "$NIGHTLY" "" "" RUNNER_TEMP="$SHARED_TEMP" \
    "STUB_RESOLVED_RUSTC=rustc 1.100.0-nightly (abc 2026-09-27)" "STUB_TOOLCHAIN_RUSTC=rustc 1.100.0-nightly (abc 2026-09-27)" \
    "STUB_TOOLCHAINS=1.98.0-x86_64-unknown-linux-gnu (default)\nnightly-2026-09-28-x86_64-unknown-linux-gnu (override)\n"
[[ $RC -eq 0 && -z $(uninstalled) ]]
report "a second call in the same job keeps the toolchain the first call installed" $? "rc=$RC uninstalled: '$(uninstalled)' out: $OUT"
[[ $(command grep '^default ' "$STATE/calls") == "default 1.98.0" ]]
report "the first toolchain installed in the job stays the default" $? "calls: $(tr '\n' ';' < "$STATE/calls")"

run_install "$PIN" "" "" STUB_UNINSTALL_STATUS=1
[[ $RC -ne 0 && $OUT == *"::error"*"rustup toolchain uninstall stable-x86_64-unknown-linux-gnu failed"* ]]
report "an uninstall rustup refuses fails the step" $? "rc=$RC out: $OUT"

# rustc-threads.pl, run by a real cargo configuration but a stub compiler.
THREADS="$REPO_ROOT/.github/actions/rust-toolchain/rustc-threads.pl"
COMPILER="$TMP_PARENT/compiler"
printf '#!/bin/sh\necho "${RUSTC_BOOTSTRAP:-unset} $*"\nexit 3\n' > "$COMPILER"
chmod +x "$COMPILER"
compile() { env -u RUSTC_BOOTSTRAP GITHUB_WORKSPACE=/w CI_RUSTC_THREADS=4 "$@" "$THREADS" "$COMPILER" --crate-name 'a b'; }
OUT=$(compile CARGO_MANIFEST_DIR=/w/crates/a); RC=$?
[[ $RC -eq 3 && $OUT == "1 --crate-name a b -Zallow-features= -Zthreads=4" ]]
report "a crate of the checkout compiles with the threads and no unstable feature" $? "rc=$RC out: $OUT"
stripped() { env CARGO_MANIFEST_DIR=/w/crates/a GITHUB_WORKSPACE=/w CI_RUSTC_THREADS=4 RUNNER_OS="$1" "$THREADS" "$COMPILER" -C strip=debuginfo -C opt-level=0 -C strip=debuginfo; }
OUT=$(stripped macOS)
[[ $OUT == "1 -C opt-level=0 -Zallow-features= -Zthreads=4" ]]
report "a Mac links without running strip" $? "out: $OUT"
OUT=$(stripped Linux)
[[ $OUT == "1 -C strip=debuginfo -C opt-level=0 -C strip=debuginfo -Zallow-features= -Zthreads=4" ]]
report "Linux keeps the strip flag" $? "out: $OUT"
for directory in /home/r/.cargo/registry/src/x /wide/crates/a ""; do
    OUT=$(compile CARGO_MANIFEST_DIR="$directory"); RC=$?
    [[ $RC -eq 3 && $OUT == "unset --crate-name a b" ]]
    report "a compile for '$directory' passes through unchanged" $? "rc=$RC out: $OUT"
done

# A compiler that breaks on threads and works without them.
broken() {
    printf '#!/usr/bin/env bash\necho run >> "%s"\n[[ $* == *-Zthreads=4* ]] || { echo "one thread, $RUSTC_BOOTSTRAP, ${*: -2}"; exit 0; }\n%s\n' "$TMP_PARENT/runs" "$1" > "$COMPILER"
    rm -f "$TMP_PARENT/runs"
}
while IFS='|' read -r name body runs; do
    broken "$body"
    OUT=$(compile CARGO_MANIFEST_DIR=/w/crates/a CARGO_CRATE_NAME=a CI_RUSTC_THREADS_LIMIT=1 2>&1); RC=$?
    [[ $(wc -l < "$TMP_PARENT/runs" | tr -d ' ') == "$runs" ]] &&
        if [[ $runs == 2 ]]; then [[ $RC -eq 0 && $OUT == "::warning title=rustc-threads::rustc "*" on a with 4 threads"*"one thread, 1, -Zallow-features= -Zthreads=1" ]]; else [[ $RC -eq 1 && -z $OUT ]]; fi
    report "$name" $? "rc=$RC out: $OUT"
done <<'CASES'
a compiler that hangs on threads is stopped and runs again on one|exec sleep 30|2
a compiler that panics on threads runs again on one|exit 101|2
a compiler that a signal ends on threads runs again on one|kill -SEGV $$|2
an ordinary compile error is reported once|exit 1|1
CASES
# A real cargo and rustc: the compiler crashes on threads once cargo has started a dependent
# on the crate's metadata, and `top` then links both crates.
PIPELINE="$TMP_PARENT/pipeline"
for crate in lower middle top; do
    mkdir -p "$PIPELINE/$crate/src"
    printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\n' "$crate" > "$PIPELINE/$crate/Cargo.toml"
done
printf '[workspace]\nmembers = ["lower", "middle", "top"]\nresolver = "2"\n' > "$PIPELINE/Cargo.toml"
printf 'lower = { path = "../lower" }\n' | tee -a "$PIPELINE/top/Cargo.toml" >> "$PIPELINE/middle/Cargo.toml"
printf 'middle = { path = "../middle" }\n' >> "$PIPELINE/top/Cargo.toml"
echo 'pub struct Low; pub fn low() -> Low { Low }' > "$PIPELINE/lower/src/lib.rs"
echo 'pub fn take(_: lower::Low) {}' > "$PIPELINE/middle/src/lib.rs"
echo 'fn main() { middle::take(lower::low()); }' > "$PIPELINE/top/src/main.rs"
printf '#!/usr/bin/env bash\n"$@" || exit\n[[ $* != *"--crate-name lower"*-Zthreads=4* ]] || { sleep 2; kill -SEGV $$; }\n' > "$TMP_PARENT/crashing"
printf '#!/usr/bin/env bash\nexec "%s" "%s" "$@"\n' "$THREADS" "$TMP_PARENT/crashing" > "$TMP_PARENT/wrapper"
chmod +x "$TMP_PARENT/crashing" "$TMP_PARENT/wrapper"
OUT=$(cd "$PIPELINE" && RUSTC_WRAPPER="$TMP_PARENT/wrapper" GITHUB_WORKSPACE="$PIPELINE" CI_RUSTC_THREADS=4 cargo run --offline 2>&1); RC=$?
[[ $RC -eq 0 && $OUT == *"rustc crashed on lower with 4 threads"* ]]
report "a crash after cargo read the crate's metadata is repaired by the second run" $? "rc=$RC out: $OUT"

# The stub is a program and not a shell script, because a shell can drop the variable itself.
printf '#!/usr/bin/env python3\nimport os\nprint(os.environ.get("CARGO_BIN_EXE_a-b"))\n' > "$COMPILER"
OUT=$(compile CARGO_MANIFEST_DIR=/w/crates/a CARGO_BIN_EXE_a-b=/w/target/a-b); RC=$?
[[ $RC -eq 0 && $OUT == /w/target/a-b ]]
report "a variable whose name no shell can assign reaches the compiler" $? "rc=$RC out: $OUT"

USE="$REPO_ROOT/.github/actions/rust-toolchain/use-rustc-threads.sh"
CARGO_DIR="$TMP_PARENT/cargo-home"
OUT=$(CARGO_HOME="$CARGO_DIR" CI_RUSTC_THREADS=4 bash "$USE" 2>&1 && CARGO_HOME="$CARGO_DIR" CI_RUSTC_THREADS=4 bash "$USE" 2>&1); RC=$?
[[ $RC -eq 0 && $(cat "$CARGO_DIR/config.toml") == "[build]"$'\n'"rustc-wrapper = \"$THREADS\"" ]]
report "cargo's home configuration names the program, also after a second call" $? "rc=$RC out: $OUT"
echo '[net]' > "$CARGO_DIR/config.toml"
OUT=$(CARGO_HOME="$CARGO_DIR" CI_RUSTC_THREADS=4 bash "$USE" 2>&1); RC=$?
[[ $RC -ne 0 && $OUT == *"::error::"* && $(cat "$CARGO_DIR/config.toml") == "[net]" ]]
report "a configuration this step did not write is refused and kept" $? "rc=$RC out: $OUT"
OUT=$(CARGO_HOME="$TMP_PARENT/other-home" CI_RUSTC_THREADS=many bash "$USE" 2>&1); RC=$?
[[ $RC -ne 0 && $OUT == *"::error::"* && ! -e "$TMP_PARENT/other-home" ]]
report "a thread count that is no number is refused" $? "rc=$RC out: $OUT"

# A published artifact comes out of an unmodified stable compiler.
OUT=$(cd "$REPO_ROOT" && command grep -lE '^\s*CI_RUSTC_THREADS:' .github/workflows/*.yml | tr '\n' ' ')
[[ $OUT == ".github/workflows/cache-warm.yml .github/workflows/ci.yml .github/workflows/crate-snapshot.yml .github/workflows/toolchain-parity.yml " ]]
report "only the workflows that publish nothing set CI_RUSTC_THREADS" $? "set in: $OUT"

echo ""
echo "rust-toolchain-action cases: $passed passed, $failed failed"
[[ $failed -eq 0 ]]
