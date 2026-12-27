# An Early-Exit Reader Under Pipefail Flips a Verdict

**Rule**: In a shell script that sets `pipefail`, never pipe into a reader that can exit before its writer finishes when the pipeline's exit status decides a verdict, a branch, or a `set -e` exit. Feed the reader a here-string, or use a reader that consumes all of its input.

## What happened

`scripts/check-protocol-deps.sh`, the gate that proves `scp-protocol` has no async runtime dependency in production, runs under `set -euo pipefail`. Its function `packages_from_other_sources` tested each dependency source against the list of workspace members with this line:

```bash
if ! printf '%s\n' "$2" | grep -Fxq -- "$source"; then
```

On one CI run the gate reported the workspace member `scp-kel` as coming "from a source other than crates.io or a workspace member". The previous run of the same commit passed. The failing log contained this line:

```
scripts/check-protocol-deps.sh: line 45: printf: write error: Broken pipe
```

## The mechanism

1. `grep -q` exits as soon as it finds its first match, and its exit closes the read end of the pipe.
2. When `printf` has more of `$2` to write at that moment, the next write fails with `EPIPE` (or the kernel sends `SIGPIPE`), and `printf` exits non-zero.
3. `pipefail` gives the pipeline the status of its rightmost stage that exited non-zero, so the pipeline reports failure although `grep` matched.
4. The `!` reads that failure as "no match", and the gate fails on a source that the list holds.

The failure depends on scheduling. It appears only when the writer still has bytes to write after the reader exits. A larger `$2`, a match near the top of the input, or a slower runner makes it more likely. A green run therefore does not show that a pipeline is free of this failure.

A failure that matters is not limited to a negated test. The same race flips `cmd | grep -q x && continue`, sends `if cmd | grep -q x` to its `else` branch, and ends a `set -e` script at `var=$(cmd | head -n 1)`, because the assignment takes the pipeline's status.

## How to recognise it

- The log contains `write error: Broken pipe` from the writer stage, or the stage's exit status is 141 (128 plus signal 13, `SIGPIPE`).
- Two runs of one commit disagree on a verdict that depends only on the tree's contents.

## The rule in practice

- The readers that can exit early include `grep -q`, `grep -m`, `head`, `sed` with a `q` command, `awk` with an `exit` statement, and a `while read` loop that breaks. This list is not complete: any reader that stops before end of input qualifies.
- To test whether a variable holds a line, write `grep -Fxq -- "$x" <<< "$var"`. A here-string gives `grep` the same bytes as `printf '%s\n' "$var"`, with no pipe and no writer that can fail.
- When the writer is a command, keep the pipe and make the reader read to end of input: write `cmd | grep -F x >/dev/null` in place of `cmd | grep -qF x`, and `cmd | sed -n 1p` in place of `cmd | head -n 1`.
- A shipping file, one that the `SHIPPING_FILES` array of `scripts/check-shipped-feature-graph.sh` names, cannot use `cmd | sed -n 1p`. That gate accepts a command that is not `cargo` only when the command's first word is in `NO_BUILD_COMMAND_WORDS`, and that list does not hold `sed`. In a shipping file, capture the writer's whole output and take the first line by parameter expansion, with no reader at all: `RELEASE_TAGS=$(git tag --list 'scp-core@*' --sort=-version:refname)`, then `PREV_TAG=${RELEASE_TAGS%%$'\n'*}`. That gives the empty string for empty output, as `head` did.
- A here-string of an empty variable feeds one empty line, exactly as `printf '%s\n' ""` does. A here-string of `printf '%s'` output that lacked a trailing newline gains one. Check whether either difference can change a match before you substitute.
- `scripts/check-shipped-feature-graph.sh` already rejects a pipe into `head`, `awk`, `grep -q` or `grep -m` anywhere in its own text (`assert_every_pipeline_reader_consumes_its_input`). No gate checks the other scripts under `scripts/`.
