#!/usr/bin/env bash
# Cases for the clippy scope in scripts/hooks/pre-commit.
#
# THE CRITERION: the hook lints the workspace members that hold a path the commit changes,
# and no member that only depends on one of them, and lints the whole workspace when a
# changed path is one the full-run lists of `scripts/pre-commit-clippy-scope.py` name.
# That script's module docstring states the rule in full.
#
# Each case builds a throwaway repository in `mktemp -d`, copies the real hook and the real
# scope script into it, and commits through that hook. `cargo` is a stub on PATH that
# records its arguments and exits 0; for `cargo metadata` it prints `metadata.json` beside
# this file, a member graph recorded from this workspace with its root replaced by
# `@ROOT@`. `python3.12` is a stub that records its arguments and runs the real interpreter
# only for the scope script. Each case reads the recorded `cargo clippy` command line and
# compares it with the exact command the criterion requires.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
HOOK="$REPO_ROOT/scripts/hooks/pre-commit"
SCOPE="$REPO_ROOT/scripts/pre-commit-clippy-scope.py"
METADATA="$HERE/metadata.json"
REAL_PYTHON="$(command -v python3.12)"
PASSED=0
FAILED=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# A hook that runs this suite could export these, and each would point git at the outer
# repository instead of the fixture.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

STUBS="$WORK/bin"
LOG="$WORK/calls.log"
mkdir -p "$STUBS"
cat > "$STUBS/cargo" <<EOF
#!/usr/bin/env bash
echo "cargo \$*" >> "$LOG"
if [ "\${1:-}" = metadata ]; then
  if [ -n "\${SCOPE_TEST_METADATA_FAILS:-}" ]; then
    echo "error: failed to parse manifest" >&2
    exit 101
  fi
  sed "s#@ROOT@#\$(pwd -P)#g" "$METADATA"
fi
exit 0
EOF
cat > "$STUBS/python3.12" <<EOF
#!/usr/bin/env bash
echo "python3.12 \$*" >> "$LOG"
if [ "\${1:-}" = scripts/pre-commit-clippy-scope.py ]; then
  exec "$REAL_PYTHON" "\$@"
fi
exit 0
EOF
chmod +x "$STUBS/cargo" "$STUBS/python3.12"
export PATH="$STUBS:$PATH"

g() { git -c commit.gpgsign=false -c core.hooksPath=scripts/hooks "$@"; }

# new_repo <dir> — a repository on `main` holding one file per path the cases edit.
new_repo() {
    local dir="$1" f
    mkdir -p "$dir/scripts/hooks"
    cd "$dir"
    git init -q -b main
    git config user.name "pre-commit-clippy-scope test"
    git config user.email "test@example.invalid"
    # Git quotes a non-ASCII path in newline-separated output only with this set, and a
    # global `core.quotePath = false` would let cases 3h and 3i pass on a hook without `-z`.
    git config core.quotePath true
    cp "$HOOK" scripts/hooks/pre-commit
    chmod +x scripts/hooks/pre-commit
    cp "$SCOPE" scripts/pre-commit-clippy-scope.py
    for stub in check-resolved-rustc.sh check-protocol-deps.sh; do
        printf '#!/usr/bin/env bash\necho "%s" >> "%s"\nexit 0\n' "$stub" "$LOG" > "scripts/$stub"
    done
    for f in Cargo.toml Cargo.lock rust-toolchain.toml crates/scp-relay/Cargo.toml \
        crates/scp-relay/src/main.rs crates/scp-relay/data.json \
        crates/scp-relay/src/extra.rs crates/scp-protocol/src/lib.rs crates/scp-runtime/src/lib.rs \
        crates/scp-runtime-governance/src/lib.rs \
        fuzz/src/lib.rs docs/notes.md; do
        mkdir -p "$(dirname "$f")"
        echo "// $f" > "$f"
    done
    git add -A
    git -c commit.gpgsign=false commit -q --no-verify -m "initial"
}

# edit <path> — change one line of a file, creating it if it is absent, and stage it.
edit() {
    mkdir -p "$(dirname "$1")"
    echo "// edited $RANDOM" >> "$1"
    git add "$1"
}

ALL_FEATURES="scp-ffi-uniffi/testing,scp-ffi/testing,scp-ffi-napi/testing,scp-core/testing,scp-runtime/testing,scp-runtime-types/testing,scp-runtime-core/testing,scp-runtime-core/saga-witness-test-mint,scp-runtime-broadcast/testing,scp-runtime-economy/testing,scp-runtime-governance/testing,scp-runtime-lifecycle/testing,scp-runtime-lifecycle-control/testing,scp-runtime-messaging/testing,scp-runtime-outlets/testing,scp-runtime-push/testing,scp-runtime-queries/testing,scp-runtime-saga/testing,scp-runtime-standing/testing,scp-runtime-trust-recovery/testing,scp-runtime-ttl-close/testing,scp-node/testing"
TAIL="--all-targets -- -D warnings"

# assert_clippy <name> <want: the exact `cargo clippy` line, or "none"> [protocol: yes|no]
# Also requires that the toolchain check ran. With `protocol` yes (the default), both
# protocol checks must have run, because the hook runs those whenever a `.rs` file changed
# or the scope script selected a member; with `no`, neither may have run.
assert_clippy() {
    local name="$1" want="$2" protocol="${3:-yes}" got checks=yes step
    got="$(command grep '^cargo clippy' "$LOG" 2>/dev/null || true)"
    [ -z "$got" ] && got=none
    if ! command grep -q "^check-resolved-rustc.sh" "$LOG" 2>/dev/null; then
        checks="no (check-resolved-rustc.sh missing)"
    fi
    for step in check-protocol-deps.sh "python3.12 scripts/check-protocol-sync.py"; do
        if command grep -q "^$step" "$LOG" 2>/dev/null; then
            [ "$protocol" = no ] && checks="no ($step ran)"
        else
            [ "$protocol" = yes ] && checks="no ($step missing)"
        fi
    done
    if [[ "$got" == "$want" && "$checks" == yes ]]; then
        echo "  ok    ${name}"
        PASSED=$((PASSED + 1))
    else
        echo "  FAIL  ${name}"
        echo "          want: ${want}"
        echo "          got:  ${got}"
        echo "          toolchain and protocol checks ran: ${checks}"
        FAILED=$((FAILED + 1))
    fi
}

echo "pre-commit — clippy lints the changed members and their dependents"

# Case 1: a leaf crate, which no member depends on.
new_repo "$WORK/leaf"
edit crates/scp-relay/src/main.rs
: > "$LOG"
g commit -q -m "leaf change" >/dev/null
assert_clippy "a change in leaf crate scp-relay lints scp-relay only" \
    "cargo clippy -p scp-relay $TAIL"

# Case 2: scp-protocol, which twenty members depend on. None of them is linted, and no
# testing feature is passed, because each feature names a package outside the selection.
new_repo "$WORK/protocol"
edit crates/scp-protocol/src/lib.rs
: > "$LOG"
g commit -q -m "protocol change" >/dev/null
assert_clippy "a change in scp-protocol lints scp-protocol and none of its dependents" \
    "cargo clippy -p scp-protocol $TAIL"

# Case 2b: scp-runtime, whose testing feature the hook passes. scp-core, scp-transport,
# scp-node and the bridges depend on it and are not linted.
new_repo "$WORK/runtime"
edit crates/scp-runtime/src/lib.rs
: > "$LOG"
g commit -q -m "runtime change" >/dev/null
assert_clippy "a change in scp-runtime lints scp-runtime with its testing feature only" \
    "cargo clippy -p scp-runtime --features scp-runtime/testing $TAIL"

# Case 2c: two members in one commit select both, in name order.
new_repo "$WORK/two-members"
edit crates/scp-runtime/src/lib.rs
edit crates/scp-protocol/src/lib.rs
: > "$LOG"
g commit -q -m "protocol and runtime change" >/dev/null
assert_clippy "a commit changing scp-protocol and scp-runtime lints exactly those two" \
    "cargo clippy -p scp-protocol -p scp-runtime --features scp-runtime/testing $TAIL"

# Case 2d: an ADR-070 runtime domain crate, whose testing feature the hook passes. The
# crate's test targets refuse to compile without it, and scp-runtime, which depends on it,
# is not linted.
new_repo "$WORK/runtime-domain"
edit crates/scp-runtime-governance/src/lib.rs
: > "$LOG"
g commit -q -m "runtime domain change" >/dev/null
assert_clippy "a change in scp-runtime-governance lints it with its testing feature only" \
    "cargo clippy -p scp-runtime-governance --features scp-runtime-governance/testing $TAIL"

# Case 2e: scp-node, whose integration tests call `Node::start_for_testing`, which its
# `testing` feature gates. A `-p scp-node` lint without that feature fails to compile them.
new_repo "$WORK/node-tests"
edit crates/scp-node/tests/integration.rs
: > "$LOG"
g commit -q -m "node test change" >/dev/null
assert_clippy "a change in scp-node lints it with its testing feature" \
    "cargo clippy -p scp-node --features scp-node/testing $TAIL"

# Case 3: the root manifest beside a leaf change.
new_repo "$WORK/manifest"
edit Cargo.toml
edit crates/scp-relay/src/main.rs
: > "$LOG"
g commit -q -m "manifest change" >/dev/null
assert_clippy "a root Cargo.toml change lints the whole workspace" \
    "cargo clippy --workspace --features $ALL_FEATURES $TAIL"

# Case 4: a member manifest beside a change in that member.
new_repo "$WORK/member-manifest"
edit crates/scp-relay/Cargo.toml
edit crates/scp-relay/src/main.rs
: > "$LOG"
g commit -q -m "member manifest change" >/dev/null
assert_clippy "a member Cargo.toml change lints the whole workspace" \
    "cargo clippy --workspace --features $ALL_FEATURES $TAIL"

# Cases 3b on: each full-run path, alone, with no `.rs` file. The three lists are written
# out here rather than read from the script, so deleting an entry from the script's
# `ROOT_WIDE`, `MEMBER_WIDE`, or `CLIPPY_CONFIG` turns that entry's case red; the check
# after the loop turns red when the script's lists and these differ in either direction.
# Each `CLIPPY_CONFIG` name is tried at the root, in `crates/` (a directory that is no
# member), and in a member.
TEST_ROOT_WIDE="Cargo.toml Cargo.lock rust-toolchain.toml rust-toolchain .cargo/config.toml .cargo/config"
TEST_MEMBER_WIDE="Cargo.toml Cargo.lock build.rs"
TEST_CLIPPY_CONFIG="clippy.toml .clippy.toml"
FULL_RUN_PATHS="$TEST_ROOT_WIDE"
for f in $TEST_MEMBER_WIDE; do FULL_RUN_PATHS="$FULL_RUN_PATHS crates/scp-relay/$f"; done
for f in $TEST_CLIPPY_CONFIG; do FULL_RUN_PATHS="$FULL_RUN_PATHS $f crates/$f crates/scp-relay/$f"; done
for f in $FULL_RUN_PATHS; do
    new_repo "$WORK/only-$(echo "$f" | tr / -)"
    edit "$f"
    : > "$LOG"
    g commit -q -m "only $f" >/dev/null
    assert_clippy "a commit changing only $f lints the whole workspace" \
        "cargo clippy --workspace --features $ALL_FEATURES $TAIL"
done
SCRIPT_LISTS="$("$REAL_PYTHON" - "$SCOPE" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("scope", sys.argv[1])
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)
print(" ".join(sorted(scope.ROOT_WIDE)))
print(" ".join(sorted(scope.MEMBER_WIDE)))
print(" ".join(sorted(scope.CLIPPY_CONFIG)))
EOF
)"
WANT_LISTS="$(echo "$TEST_ROOT_WIDE" | tr ' ' '\n' | LC_ALL=C sort | xargs)
$(echo "$TEST_MEMBER_WIDE" | tr ' ' '\n' | LC_ALL=C sort | xargs)
$(echo "$TEST_CLIPPY_CONFIG" | tr ' ' '\n' | LC_ALL=C sort | xargs)"
if [[ "$SCRIPT_LISTS" == "$WANT_LISTS" ]]; then
    echo "  ok    the script's ROOT_WIDE, MEMBER_WIDE, and CLIPPY_CONFIG equal the lists these cases cover"
    PASSED=$((PASSED + 1))
else
    echo "  FAIL  the script's ROOT_WIDE, MEMBER_WIDE, and CLIPPY_CONFIG equal the lists these cases cover"
    echo "          want: ${WANT_LISTS}"
    echo "          got:  ${SCRIPT_LISTS}"
    FAILED=$((FAILED + 1))
fi

# Case 3f: a non-Rust file inside a member, with no `.rs` file.
new_repo "$WORK/member-data"
edit crates/scp-relay/data.json
: > "$LOG"
g commit -q -m "relay data change" >/dev/null
assert_clippy "a commit changing only a non-Rust file in scp-relay lints scp-relay" \
    "cargo clippy -p scp-relay $TAIL"

# Case 3g: a file in no member, with no `.rs` file, runs neither clippy nor the protocol checks.
new_repo "$WORK/docs"
edit docs/notes.md
: > "$LOG"
g commit -q -m "docs change" >/dev/null
assert_clippy "a commit changing only docs/notes.md runs no clippy and no protocol check" none no

# Case 3h: a non-ASCII file name in a member. Read without `-z`, git prints the path quoted
# with octal escapes, which matches no member.
new_repo "$WORK/non-ascii-member"
edit "crates/scp-relay/src/é.rs"
: > "$LOG"
g commit -q -m "non-ASCII relay module" >/dev/null
assert_clippy "a commit adding only crates/scp-relay/src/é.rs lints scp-relay" \
    "cargo clippy -p scp-relay $TAIL"

# Case 3i: a non-ASCII `.rs` file name in no member. The hook's `*.rs` match must still see
# it, so the protocol checks run and the notice names the path as written.
new_repo "$WORK/non-ascii-fuzz"
edit "fuzz/src/é.rs"
: > "$LOG"
OUT="$(g commit -q -m "non-ASCII fuzz module" 2>&1)"
assert_clippy "a commit adding only fuzz/src/é.rs runs the protocol checks and no clippy" none
if [[ "$OUT" == *"clippy scope: fuzz/src/é.rs is in no workspace member; not linted"* ]]; then
    echo "  ok    a passing commit names the unlinted non-ASCII path as written"
    PASSED=$((PASSED + 1))
else
    echo "  FAIL  a passing commit names the unlinted non-ASCII path as written"
    echo "          got: ${OUT}"
    FAILED=$((FAILED + 1))
fi

# Case 5: a .rs file in the standalone fuzz workspace. The author sees which path went unlinted.
new_repo "$WORK/fuzz"
edit fuzz/src/lib.rs
: > "$LOG"
OUT="$(g commit -q -m "fuzz change" 2>&1)"
assert_clippy "a change only under fuzz/ runs no clippy and the commit succeeds" none
if [[ "$OUT" == *"clippy scope: fuzz/src/lib.rs is in no workspace member; not linted"* \
    && "$OUT" == *"clippy skipped: no changed path is in a workspace member"* ]]; then
    echo "  ok    a passing fuzz-only commit prints the unlinted path and the skip notice"
    PASSED=$((PASSED + 1))
else
    echo "  FAIL  a passing fuzz-only commit prints the unlinted path and the skip notice"
    echo "          got: ${OUT}"
    FAILED=$((FAILED + 1))
fi

# Case 6: a commit that only deletes a .rs file changes what its crate compiles.
new_repo "$WORK/delete"
git rm -q crates/scp-relay/src/extra.rs
: > "$LOG"
g commit -q -m "delete a relay module" >/dev/null
assert_clippy "a commit that only deletes a .rs file in scp-relay lints scp-relay" \
    "cargo clippy -p scp-relay $TAIL"

# Case 6b: a commit that only replaces a .rs file with a symlink stages a type change (`T`),
# and the crate then compiles the symlink's target.
new_repo "$WORK/typechange"
rm crates/scp-relay/src/extra.rs
ln -s main.rs crates/scp-relay/src/extra.rs
git add crates/scp-relay/src/extra.rs
: > "$LOG"
g commit -q -m "replace a relay module with a symlink" >/dev/null
assert_clippy "a commit that only replaces a .rs file in scp-relay with a symlink lints scp-relay" \
    "cargo clippy -p scp-relay $TAIL"

# Case 7: a commit that only renames a .rs file out of scp-relay into the fuzz workspace.
new_repo "$WORK/rename"
mkdir -p fuzz/src
git mv crates/scp-relay/src/extra.rs fuzz/src/extra.rs
: > "$LOG"
g commit -q -m "move a relay module" >/dev/null
assert_clippy "a commit that only moves a .rs file out of scp-relay lints scp-relay" \
    "cargo clippy -p scp-relay $TAIL"

# Case 8: a merge. `feature` changes scp-relay, `main` changes scp-protocol, and `feature`
# merges `main`. Only scp-relay differs from the merged-in head, so only scp-relay is
# linted; a selection read from every staged path would also lint scp-protocol's dependents.
new_repo "$WORK/merge"
git checkout -q -b feature
edit crates/scp-relay/src/main.rs
git -c commit.gpgsign=false commit -q --no-verify -m "relay change on feature"
git checkout -q main
edit crates/scp-protocol/src/lib.rs
git -c commit.gpgsign=false commit -q --no-verify -m "protocol change on main"
git checkout -q feature
git merge -q --no-ff --no-commit main >/dev/null 2>&1
: > "$LOG"
g commit -q -m "merge main into feature" >/dev/null
assert_clippy "a merge selects from the files that differ from the merged-in head" \
    "cargo clippy -p scp-relay $TAIL"

# assert_fmt <name> <want: the exact `cargo fmt` line, or "none">
assert_fmt() {
    local name="$1" want="$2" got
    got="$(command grep '^cargo fmt' "$LOG" 2>/dev/null || true)"
    [ -z "$got" ] && got=none
    if [[ "$got" == "$want" ]]; then
        echo "  ok    ${name}"
        PASSED=$((PASSED + 1))
    else
        echo "  FAIL  ${name}"
        echo "          want: ${want}"
        echo "          got:  ${got}"
        FAILED=$((FAILED + 1))
    fi
}

# Cases 10-13: the format step formats the members holding a staged path, plus the members
# holding a tracked `.rs` file the working tree modified, since `git add -u` stages those.
new_repo "$WORK/fmt-runtime"
edit crates/scp-runtime/src/lib.rs
: > "$LOG"
g commit -q -m "runtime change" >/dev/null
assert_fmt "a change in scp-runtime formats scp-runtime only" "cargo fmt -p scp-runtime"

new_repo "$WORK/fmt-unstaged"
edit crates/scp-runtime/src/lib.rs
echo "// unstaged edit" >> crates/scp-protocol/src/lib.rs
: > "$LOG"
g commit -q -m "runtime change, protocol edit left unstaged" >/dev/null
assert_fmt "an unstaged edit to a tracked .rs file adds its member to the format step" \
    "cargo fmt -p scp-protocol -p scp-runtime"

new_repo "$WORK/fmt-root"
edit Cargo.toml
edit crates/scp-relay/src/main.rs
: > "$LOG"
g commit -q -m "manifest change" >/dev/null
assert_fmt "a root Cargo.toml change formats every member" "cargo fmt --all"

new_repo "$WORK/fmt-metadata-fails"
edit crates/scp-relay/src/main.rs
: > "$LOG"
SCOPE_TEST_METADATA_FAILS=1 g commit -q -m "metadata fails" >/dev/null 2>&1 || true
assert_fmt "a format step that cannot read the member graph formats every member" "cargo fmt --all"

# Case 14: the protocol checks run beside clippy, and a failing one still rejects the commit.
new_repo "$WORK/protocol-deps-fails"
printf '#!/usr/bin/env bash\necho "check-protocol-deps.sh" >> "%s"\nexit 1\n' "$LOG" \
    > scripts/check-protocol-deps.sh
git -c commit.gpgsign=false commit -q --no-verify -am "failing protocol-deps stub"
edit crates/scp-relay/src/main.rs
: > "$LOG"
if g commit -q -m "relay change" >/dev/null 2>&1; then
    echo "  FAIL  a failing check-protocol-deps.sh rejects the commit (the commit succeeded)"
    FAILED=$((FAILED + 1))
else
    echo "  ok    a failing check-protocol-deps.sh rejects the commit"
    PASSED=$((PASSED + 1))
fi

# Case 9: cargo metadata fails, so the hook cannot read the member graph and must fail.
new_repo "$WORK/metadata-fails"
edit crates/scp-relay/src/main.rs
: > "$LOG"
if SCOPE_TEST_METADATA_FAILS=1 g commit -q -m "metadata fails" >/dev/null 2>&1; then
    echo "  FAIL  a commit whose clippy scope cannot be computed is rejected (the commit succeeded)"
    FAILED=$((FAILED + 1))
else
    echo "  ok    a commit whose clippy scope cannot be computed is rejected"
    PASSED=$((PASSED + 1))
fi

echo ""
echo "passed: ${PASSED}  failed: ${FAILED}"
[[ "$FAILED" -eq 0 ]]
