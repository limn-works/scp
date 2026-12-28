#!/usr/bin/env bash
# Cases for the clippy scope in scripts/hooks/pre-push and the steps of scripts/hooks/pre-commit
# that read the same script.
#
# THE CRITERION: the push hook lints the workspace members that hold a path the push changes,
# and no member that only depends on one of them, and lints the whole workspace when a
# changed path is one the full-run lists of `scripts/pre-commit-clippy-scope.py` name.
# That script's module docstring states the rule in full.
#
# Each case builds a throwaway repository in `mktemp -d` with a bare remote beside it, copies
# the real hooks and the real scope script into it, and commits and pushes through them. `cargo` is a stub on PATH that
# records its arguments and exits 0; for `cargo metadata` it prints `metadata.json` beside
# this file, a member graph recorded from this workspace with its root replaced by
# `@ROOT@`. `python3.12` is a stub that records its arguments and runs the real interpreter
# only for the scope script. Each case reads the recorded `cargo clippy` command line and
# compares it with the exact command the criterion requires.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
HOOK="$REPO_ROOT/scripts/hooks/pre-commit"
PUSH_HOOK="$REPO_ROOT/scripts/hooks/pre-push"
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
if [ "\${1:-}" = clippy ] && [ -n "\${SCOPE_TEST_CLIPPY_FAILS:-}" ]; then exit 101; fi
exit 0
EOF
cat > "$STUBS/python3.12" <<EOF
#!/usr/bin/env bash
echo "python3.12 \$*" >> "$LOG"
if [ "\${1:-}" = scripts/pre-commit-clippy-scope.py ] || [ "\${1:-}" = -c ]; then
  exec "$REAL_PYTHON" "\$@"
fi
if [ "\${1:-}" = scripts/check-protocol-sync.py ] && [ -n "\${SCOPE_TEST_SYNC_FAILS:-}" ]; then
  exit 1
fi
exit 0
EOF
# The hook formats each file through rustfmt's stdin. The stub drops trailing spaces, so a
# case can read from the committed file whether the hook formatted it, and it fails on a
# file holding PARSE_ERROR, as rustfmt does on a file it cannot parse.
cat > "$STUBS/rustfmt" <<EOF
#!/usr/bin/env bash
echo "rustfmt \$*" >> "$LOG"
input="\$(cat)"
case "\$input" in *PARSE_ERROR*) exit 1 ;; esac
printf '%s\n' "\$input" | sed 's/ *\$//'
EOF
chmod +x "$STUBS/cargo" "$STUBS/python3.12" "$STUBS/rustfmt"
export PATH="$STUBS:$PATH"

g() { git -c commit.gpgsign=false -c core.hooksPath=scripts/hooks "$@"; }

# push_topic — push HEAD to the remote's `topic` branch through the hook.
push_topic() { g push -q origin HEAD:refs/heads/topic; }

# land <commit args> — commit through the hooks, require that the commit ran no clippy, push.
land() {
    g commit "$@"
    if command grep -q '^cargo clippy' "$LOG"; then
        echo "  FAIL  a commit ran clippy (${*: -1})"
        FAILED=$((FAILED + 1))
    fi
    push_topic
}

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
    cp "$PUSH_HOOK" scripts/hooks/pre-push
    chmod +x scripts/hooks/pre-commit scripts/hooks/pre-push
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
    git init -q --bare "$dir.git"
    git remote add origin "$dir.git"
    git push -q --no-verify origin main
}

# edit_async <path> — like edit, with a line that holds the word `async`.
edit_async() {
    echo "// async edit $RANDOM" >> "$1"
    git add "$1"
}

# edit <path> — change one line of a file, creating it if it is absent, and stage it.
edit() {
    mkdir -p "$(dirname "$1")"
    echo "// edited $RANDOM" >> "$1"
    git add "$1"
}

ALL_FEATURES="scp-ffi-uniffi/testing,scp-ffi/testing,scp-ffi-napi/testing,scp-core/testing,scp-runtime/testing,scp-runtime-types/testing,scp-runtime-core/testing,scp-runtime-core/saga-witness-test-mint,scp-runtime-broadcast/testing,scp-runtime-economy/testing,scp-runtime-governance/testing,scp-runtime-lifecycle/testing,scp-runtime-lifecycle-control/testing,scp-runtime-messaging/testing,scp-runtime-outlets/testing,scp-runtime-push/testing,scp-runtime-queries/testing,scp-runtime-saga/testing,scp-runtime-standing/testing,scp-runtime-trust-recovery/testing,scp-runtime-ttl-close/testing"
TAIL="--all-targets -- -D warnings"

# assert_clippy <name> <want: the exact `cargo clippy` line, or "none"> [protocol: none|sync|deps]
# Also requires that the toolchain check ran, and that exactly the protocol check `protocol`
# names ran: `sync` for check-protocol-sync.py, which reads scp-protocol's sources, `deps`
# for check-protocol-deps.sh, which reads manifests and cargo configuration, and `none`
# (the default) for neither.
assert_clippy() {
    local name="$1" want="$2" protocol="${3:-none}" got checks=yes ran=none
    got="$(command grep '^cargo clippy' "$LOG" 2>/dev/null || true)"
    [ -z "$got" ] && got=none
    if ! command grep -q "^check-resolved-rustc.sh" "$LOG" 2>/dev/null; then
        checks="no (check-resolved-rustc.sh missing)"
    fi
    if command grep -q '^python3.12 scripts/check-protocol-sync.py' "$LOG" 2>/dev/null; then ran=sync; fi
    if command grep -q '^check-protocol-deps.sh' "$LOG" 2>/dev/null; then
        if [ "$ran" = sync ]; then ran=both; else ran=deps; fi
    fi
    [ "$ran" = "$protocol" ] || checks="no (protocol checks: want $protocol, ran $ran)"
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

echo "pre-push — clippy lints the changed members and none of their dependents"

# Case 1: a leaf crate, which no member depends on.
new_repo "$WORK/leaf"
edit crates/scp-relay/src/main.rs
: > "$LOG"
land -q -m "leaf change" >/dev/null
assert_clippy "a change in leaf crate scp-relay lints scp-relay only" \
    "cargo clippy -Z feature-unification -p scp-relay $TAIL"

# Case 2: scp-protocol, which twenty members depend on. None of them is linted, and no
# testing feature is passed, because each feature names a package outside the selection.
new_repo "$WORK/protocol"
edit_async crates/scp-protocol/src/lib.rs
: > "$LOG"
land -q -m "protocol change" >/dev/null
assert_clippy "a change in scp-protocol lints scp-protocol and none of its dependents" \
    "cargo clippy -Z feature-unification -p scp-protocol $TAIL" sync

# Case 2b: scp-runtime, whose testing feature the hook passes. scp-core, scp-transport,
# scp-node and the bridges depend on it and are not linted.
new_repo "$WORK/runtime"
edit crates/scp-runtime/src/lib.rs
: > "$LOG"
land -q -m "runtime change" >/dev/null
assert_clippy "a change in scp-runtime lints scp-runtime with its testing feature only" \
    "cargo clippy -Z feature-unification -p scp-runtime --features scp-runtime/testing $TAIL"

# Case 2c: two members in one commit select both, in name order.
new_repo "$WORK/two-members"
edit crates/scp-runtime/src/lib.rs
edit crates/scp-protocol/src/lib.rs
: > "$LOG"
land -q -m "protocol and runtime change" >/dev/null
assert_clippy "a commit changing scp-protocol and scp-runtime lints exactly those two" \
    "cargo clippy -Z feature-unification -p scp-protocol -p scp-runtime --features scp-runtime/testing $TAIL"

# Case 2d: an ADR-070 runtime domain crate, whose testing feature the hook passes. The
# crate's test targets refuse to compile without it, and scp-runtime, which depends on it,
# is not linted.
new_repo "$WORK/runtime-domain"
edit crates/scp-runtime-governance/src/lib.rs
: > "$LOG"
land -q -m "runtime domain change" >/dev/null
assert_clippy "a change in scp-runtime-governance lints it with its testing feature only" \
    "cargo clippy -Z feature-unification -p scp-runtime-governance --features scp-runtime-governance/testing $TAIL"

# Case 3: the root manifest beside a leaf change.
new_repo "$WORK/manifest"
edit Cargo.toml
edit crates/scp-relay/src/main.rs
: > "$LOG"
land -q -m "manifest change" >/dev/null
assert_clippy "a root Cargo.toml change lints the whole workspace" \
    "cargo clippy -Z feature-unification --workspace --features $ALL_FEATURES $TAIL" deps

# Case 4: a member manifest beside a change in that member.
new_repo "$WORK/member-manifest"
edit crates/scp-relay/Cargo.toml
edit crates/scp-relay/src/main.rs
: > "$LOG"
land -q -m "member manifest change" >/dev/null
assert_clippy "a member Cargo.toml change lints the whole workspace" \
    "cargo clippy -Z feature-unification --workspace --features $ALL_FEATURES $TAIL" deps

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
    land -q -m "only $f" >/dev/null
    # build.rs and the clippy configs decide no dependency tree.
    case "$f" in *build.rs | *clippy.toml) protocol=none ;; *) protocol=deps ;; esac
    assert_clippy "a commit changing only $f lints the whole workspace" \
        "cargo clippy -Z feature-unification --workspace --features $ALL_FEATURES $TAIL" "$protocol"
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
land -q -m "relay data change" >/dev/null
assert_clippy "a commit changing only a non-Rust file in scp-relay lints scp-relay" \
    "cargo clippy -Z feature-unification -p scp-relay $TAIL"

# Case 3g: a file in no member, with no `.rs` file, runs neither clippy nor the protocol checks.
new_repo "$WORK/docs"
edit docs/notes.md
: > "$LOG"
land -q -m "docs change" >/dev/null
assert_clippy "a commit changing only docs/notes.md runs no clippy and no protocol check" none

# Case 3h: a non-ASCII file name in a member. Read without `-z`, git prints the path quoted
# with octal escapes, which matches no member.
new_repo "$WORK/non-ascii-member"
edit "crates/scp-relay/src/é.rs"
: > "$LOG"
land -q -m "non-ASCII relay module" >/dev/null
assert_clippy "a commit adding only crates/scp-relay/src/é.rs lints scp-relay" \
    "cargo clippy -Z feature-unification -p scp-relay $TAIL"

# Case 3i: a non-ASCII `.rs` file name in no member. The hook's `*.rs` match must still see
# it, so the notice names the path as written.
new_repo "$WORK/non-ascii-fuzz"
edit "fuzz/src/é.rs"
: > "$LOG"
OUT="$(land -q -m "non-ASCII fuzz module" 2>&1)"
assert_clippy "a commit adding only fuzz/src/é.rs runs no clippy and no protocol check" none
if [[ "$OUT" == *"clippy scope: fuzz/src/é.rs is in no workspace member; not linted"* ]]; then
    echo "  ok    a passing push names the unlinted non-ASCII path as written"
    PASSED=$((PASSED + 1))
else
    echo "  FAIL  a passing push names the unlinted non-ASCII path as written"
    echo "          got: ${OUT}"
    FAILED=$((FAILED + 1))
fi

# Case 5: a .rs file in the standalone fuzz workspace. The author sees which path went unlinted.
new_repo "$WORK/fuzz"
edit fuzz/src/lib.rs
: > "$LOG"
OUT="$(land -q -m "fuzz change" 2>&1)"
assert_clippy "a change only under fuzz/ runs no clippy and the push succeeds" none
if [[ "$OUT" == *"clippy scope: fuzz/src/lib.rs is in no workspace member; not linted"* ]]; then
    echo "  ok    a passing fuzz-only push prints the unlinted path"
    PASSED=$((PASSED + 1))
else
    echo "  FAIL  a passing fuzz-only push prints the unlinted path"
    echo "          got: ${OUT}"
    FAILED=$((FAILED + 1))
fi

# Case 6: a commit that only deletes a .rs file changes what its crate compiles.
new_repo "$WORK/delete"
git rm -q crates/scp-relay/src/extra.rs
: > "$LOG"
land -q -m "delete a relay module" >/dev/null
assert_clippy "a commit that only deletes a .rs file in scp-relay lints scp-relay" \
    "cargo clippy -Z feature-unification -p scp-relay $TAIL"

# Case 6b: a commit that only replaces a .rs file with a symlink stages a type change (`T`),
# and the crate then compiles the symlink's target.
new_repo "$WORK/typechange"
rm crates/scp-relay/src/extra.rs
ln -s main.rs crates/scp-relay/src/extra.rs
git add crates/scp-relay/src/extra.rs
: > "$LOG"
land -q -m "replace a relay module with a symlink" >/dev/null
assert_clippy "a commit that only replaces a .rs file in scp-relay with a symlink lints scp-relay" \
    "cargo clippy -Z feature-unification -p scp-relay $TAIL"

# Case 7: a commit that only renames a .rs file out of scp-relay into the fuzz workspace.
new_repo "$WORK/rename"
mkdir -p fuzz/src
git mv crates/scp-relay/src/extra.rs fuzz/src/extra.rs
: > "$LOG"
land -q -m "move a relay module" >/dev/null
assert_clippy "a commit that only moves a .rs file out of scp-relay lints scp-relay" \
    "cargo clippy -Z feature-unification -p scp-relay $TAIL"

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
git push -q --no-verify origin main
git checkout -q feature
git merge -q --no-ff --no-commit main >/dev/null 2>&1
: > "$LOG"
land -q -m "merge main into feature" >/dev/null
assert_clippy "a merge selects from the files that differ from the merged-in head" \
    "cargo clippy -Z feature-unification -p scp-relay $TAIL"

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

# assert_formatted <name> <path> <yes|no> — whether the commit holds <path> formatted.
assert_formatted() {
    local name="$1" want="$3" got=yes
    if git show "HEAD:$2" | command grep -q ' $'; then got=no; fi
    if [[ "$got" == "$want" ]]; then
        echo "  ok    ${name}"
        PASSED=$((PASSED + 1))
    else
        echo "  FAIL  ${name} (formatted: ${got}, want ${want})"
        FAILED=$((FAILED + 1))
    fi
}

# Cases 10-13: the format step formats the staged `.rs` files members hold, plus the tracked
# `.rs` files the working tree modified, since `git add -u` stages those, and no other file.
new_repo "$WORK/fmt-staged"
echo "// untouched   " > crates/scp-runtime/src/other.rs
echo "// fuzz   " > fuzz/src/lib.rs
git add -A
git -c commit.gpgsign=false commit -q --no-verify -m "unformatted files"
echo "// staged   " >> crates/scp-runtime/src/lib.rs
echo "// spaced   " > "crates/scp-runtime/src/a b.rs"
echo "// fuzz edit   " >> fuzz/src/lib.rs
echo "PARSE_ERROR   " > crates/scp-runtime/src/broken.rs
git add -A
: > "$LOG"
g commit -q -m "runtime change" >/dev/null
assert_formatted "a staged .rs file is formatted" crates/scp-runtime/src/lib.rs yes
assert_formatted "a staged .rs file with a space in its name is formatted" "crates/scp-runtime/src/a b.rs" yes
assert_formatted "a .rs file the commit does not change is left alone" crates/scp-runtime/src/other.rs no
assert_formatted "a .rs file in no member is left alone" fuzz/src/lib.rs no
assert_formatted "a .rs file rustfmt rejects keeps its content" crates/scp-runtime/src/broken.rs no
assert_fmt "a change in one member starts no cargo fmt" none

new_repo "$WORK/fmt-unstaged"
edit crates/scp-runtime/src/lib.rs
echo "// unstaged edit   " >> crates/scp-protocol/src/lib.rs
: > "$LOG"
g commit -q -m "runtime change, protocol edit left unstaged" >/dev/null
assert_formatted "an unstaged edit to a tracked .rs file is formatted before it is staged" \
    crates/scp-protocol/src/lib.rs yes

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

# Case 14: the protocol checks run on commit, and a failing one still rejects the commit.
new_repo "$WORK/protocol-deps-fails"
printf '#!/usr/bin/env bash\necho "check-protocol-deps.sh" >> "%s"\nexit 1\n' "$LOG" \
    > scripts/check-protocol-deps.sh
git -c commit.gpgsign=false commit -q --no-verify -am "failing protocol-deps stub"
edit crates/scp-relay/Cargo.toml
if g commit -q -m "relay manifest change" >/dev/null 2>&1; then
    echo "  FAIL  a failing check-protocol-deps.sh rejects the commit (the commit succeeded)"
    FAILED=$((FAILED + 1))
else
    echo "  ok    a failing check-protocol-deps.sh rejects the commit"
    PASSED=$((PASSED + 1))
fi

# Case 14b: the same for check-protocol-sync.py, which the python3.12 stub answers for.
new_repo "$WORK/protocol-sync-fails"
edit_async crates/scp-protocol/src/lib.rs
if SCOPE_TEST_SYNC_FAILS=1 g commit -q -m "protocol change" >/dev/null 2>&1; then
    echo "  FAIL  a failing check-protocol-sync.py rejects the commit (the commit succeeded)"
    FAILED=$((FAILED + 1))
else
    echo "  ok    a failing check-protocol-sync.py rejects the commit"
    PASSED=$((PASSED + 1))
fi

# assert_push_rejected <name> <env assignment> — the push must fail and leave no topic branch.
assert_push_rejected() {
    if env "$2" git -c core.hooksPath=scripts/hooks push -q origin HEAD:refs/heads/topic >/dev/null 2>&1 \
        || git ls-remote --exit-code origin refs/heads/topic >/dev/null; then
        echo "  FAIL  $1 (the push succeeded)"
        FAILED=$((FAILED + 1))
    else
        echo "  ok    $1"
        PASSED=$((PASSED + 1))
    fi
}

# Case 9: cargo metadata fails, so the hook cannot read the member graph and must fail.
new_repo "$WORK/metadata-fails"
edit crates/scp-relay/src/main.rs
g commit -q -m "relay change" >/dev/null
assert_push_rejected "a push whose clippy scope cannot be computed is rejected" SCOPE_TEST_METADATA_FAILS=1

# Case 15: clippy fails.
assert_push_rejected "a push clippy fails on is rejected" SCOPE_TEST_CLIPPY_FAILS=1

# Case 16: a push lints every member its commits change, and the next push of the branch
# lints only what changed since.
new_repo "$WORK/two-pushes"
edit crates/scp-relay/src/main.rs
g commit -q -m "relay change" >/dev/null
edit_async crates/scp-protocol/src/lib.rs
: > "$LOG"
land -q -m "protocol change" >/dev/null
assert_clippy "a push of two commits lints the members both change" \
    "cargo clippy -Z feature-unification -p scp-protocol -p scp-relay $TAIL" sync
edit crates/scp-runtime/src/lib.rs
: > "$LOG"
land -q -m "runtime change" >/dev/null
assert_clippy "a second push lints only the members changed since the first" \
    "cargo clippy -Z feature-unification -p scp-runtime --features scp-runtime/testing $TAIL"

# Case 17: merging main into a pushed branch lints none of what main brought in.
git checkout -q main
edit crates/scp-runtime-governance/src/lib.rs
git -c commit.gpgsign=false commit -q --no-verify -m "governance change on main"
git push -q --no-verify origin main
git checkout -q -b topic origin/topic 2>/dev/null
git merge -q --no-ff --no-commit main >/dev/null 2>&1
edit crates/scp-relay/src/main.rs
: > "$LOG"
land -q -m "merge main, edit relay" >/dev/null
assert_clippy "a push after merging main lints the branch's own change only" \
    "cargo clippy -Z feature-unification -p scp-relay $TAIL"

# Case 18: clippy reads the working tree, so a push of another commit is not linted, and
# deleting a remote branch pushes no commit.
new_repo "$WORK/other-commit"
edit crates/scp-relay/src/main.rs
g commit -q -m "relay change" >/dev/null
git branch other
git reset -q --hard HEAD~1
: > "$LOG"
OUT="$(g push -q origin other 2>&1)"
g push -q origin :other
if ! command grep -q '^cargo clippy' "$LOG" && [[ "$OUT" == *"refs/heads/other is not the checked-out commit"* ]]; then
    echo "  ok    pushing a commit that is not checked out runs no clippy and says so"
    PASSED=$((PASSED + 1))
else
    echo "  FAIL  pushing a commit that is not checked out runs no clippy and says so"
    echo "          got: ${OUT}"
    FAILED=$((FAILED + 1))
fi

echo ""
echo "passed: ${PASSED}  failed: ${FAILED}"
[[ "$FAILED" -eq 0 ]]
