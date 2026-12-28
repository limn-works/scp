#!/usr/bin/env bash
# Runs scripts/ci-retry-hung-jobs.py against a stub `gh` that serves one run's jobs and
# their annotations and records whether a re-run was asked for. The two GitHub messages
# are copied from annotations of this repository's runs or of GitHub's own report.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin"

cat > "$WORK/bin/gh" <<'STUB'
#!/usr/bin/env python3
import json, os, re, sys

work, path = os.environ["STUB_WORK"], sys.argv[-1]
jobs = json.loads(os.environ["STUB_JOBS"])
run = "repos/o/r/actions/runs/7"
if sys.argv[1:] == ["api", "--method", "POST", f"{run}/rerun-failed-jobs"]:
    open(f"{work}/rerun", "a").write("x")
elif "repos/o/r/actions/workflows/ci.yml/dispatches" in sys.argv:
    assert sys.argv[-4:] == ["-f", "ref=refs/heads/q", "-f", "inputs[base_sha]=b1"], sys.argv
    open(f"{work}/rerun", "a").write("x")
elif path == "repos/o/r/actions/workflows/ci.yml/runs?event=workflow_dispatch&head_sha=q1":
    assert os.path.exists(f"{work}/rerun")
    found = [{"id": 8, "html_url": "https://example.com/8"}] if os.environ["STUB_SECOND"] != "none" else []
    print(json.dumps({"workflow_runs": found}))
elif path == "repos/o/r/actions/runs/8":
    # The first read fails and the second finds the run open.
    reads = open(f"{work}/reads", "a+"); reads.write("x"); reads.seek(0)
    n = len(reads.read())
    if n == 1:
        sys.exit("gh: Server Error (HTTP 502)")
    print(json.dumps({"status": "completed" if n > 2 else "in_progress", "conclusion": os.environ["STUB_SECOND"]}))
elif path.endswith("&page=1") and os.path.exists(f"{work}/limited"):
    os.remove(f"{work}/limited")
    sys.exit("gh: API rate limit exceeded for installation (HTTP 403)")
elif match := re.fullmatch(rf"{run}/jobs\?per_page=30&page=(\d+)", path):
    page = int(match[1])
    rows = [{"id": n, "name": j[0], "conclusion": j[1]} for n, j in enumerate(jobs)]
    print(json.dumps({"jobs": rows[(page - 1) * 30 : page * 30]}))
elif match := re.fullmatch(r"repos/o/r/check-runs/(\d+)/annotations", path):
    print(json.dumps([{"message": m} for m in jobs[int(match[1])][2:]]))
elif path == run:
    print(json.dumps({"head_repository": {"full_name": "o/r"}, "head_branch": "a/b",
                      "head_sha": "s1", "html_url": "https://example.com/7"}))
elif path == "repos/o/r/git/ref/heads/a/b":
    print(json.dumps({"object": {"sha": os.environ["STUB_HEAD"]}}))
else:
    sys.exit(f"unexpected call: {sys.argv}")
STUB
chmod +x "$WORK/bin/gh"

failed=0
# expect <reruns> <what> <head sha> <jobs JSON: [name, conclusion, annotation...]>
expect() {
    rm -f "$WORK/rerun"
    local out reruns=0
    out=$(PATH="$WORK/bin:$PATH" STUB_WORK="$WORK" STUB_HEAD="$3" STUB_JOBS="$4" GITHUB_REPOSITORY=o/r \
        CI_RETRY_POLL_SECONDS=0 python3 "$ROOT/scripts/ci-retry-hung-jobs.py" 7 2>&1) || { echo "FAIL: $2: $out"; failed=1; return; }
    [[ ! -f $WORK/rerun ]] || reruns=$(wc -c < "$WORK/rerun" | tr -d ' ')
    if [[ $reruns == "$1" ]]; then echo "PASS: $2"; else echo "FAIL: $2: $reruns re-runs; $out"; failed=1; fi
}

TIMED_OUT='["wasm","cancelled","The job has exceeded the maximum execution time of 7m0s"]'
LOST='["mac","failure","The hosted runner lost communication with the server. Anything in your workflow that terminates the runner process can cause this error."]'
WAITER='["scaffold","failure","job '"'wasm'"' ended in cancelled, so artifact glue will not come"]'
BROKEN='["fmt","failure","Process completed with exit code 1."]'
CANCELLED='["fmt","cancelled","The run was canceled by @someone."]'
CI='["ci","failure","Process completed with exit code 1."]'
PASSING=$(python3 -c 'print(",".join(["[\"ok\",\"success\"]"] * 30))')

expect 1 "a timed-out job runs again" s1 "[$TIMED_OUT,$CI]"
touch "$WORK/limited"
expect 1 "a read GitHub refuses once is made again" s1 "[$TIMED_OUT,$CI]"
[[ ! -e $WORK/limited ]] || { echo "FAIL: the stub refused no read"; failed=1; }
expect 1 "a job whose machine was lost runs again" s1 "[$LOST,$CI]"
expect 1 "a job on the second page is read" s1 "[$PASSING,$TIMED_OUT]"
expect 1 "a job that waited on the timed-out one does not stop the re-run" s1 "[$TIMED_OUT,$WAITER,$CI]"
expect 0 "a real failure beside a hang stops the re-run" s1 "[$TIMED_OUT,$BROKEN,$CI]"
expect 0 "a run a person cancelled is left alone" s1 "[$CANCELLED,$CI]"
expect 0 "a hang in a run a person then cancelled is left alone" s1 "[$TIMED_OUT,$CANCELLED]"
expect 0 "a branch with a newer commit is left alone" s2 "[$TIMED_OUT,$CI]"

# expect_queue <exit status> <runs started> <what> <second run's conclusion, or none> <jobs JSON>
expect_queue() {
    rm -f "$WORK/rerun" "$WORK/reads"
    local out rc=0 runs=0
    out=$(PATH="$WORK/bin:$PATH" STUB_WORK="$WORK" STUB_SECOND="$4" STUB_JOBS="$5" GITHUB_REPOSITORY=o/r \
        GITHUB_REF=refs/heads/q GITHUB_SHA=q1 BASE_SHA=b1 CI_RETRY_POLL_SECONDS=0 \
        python3 "$ROOT/scripts/ci-retry-hung-jobs.py" --in-queue 7 2>&1) || rc=$?
    [[ ! -f $WORK/rerun ]] || runs=$(wc -c < "$WORK/rerun" | tr -d ' ')
    if [[ $rc == "$1" && $runs == "$2" ]]; then echo "PASS: queue: $3"; else echo "FAIL: queue: $3: exit $rc, $runs runs; $out"; failed=1; fi
}

OPEN_CI='["ci",null]'
expect_queue 0 1 "a hang passes when the second run passes" success "[$TIMED_OUT,$OPEN_CI]"
expect_queue 1 1 "a hang fails when the second run fails" failure "[$TIMED_OUT,$OPEN_CI]"
expect_queue 1 1 "a hang fails when the second run never starts" none "[$TIMED_OUT,$OPEN_CI]"
expect_queue 1 0 "a real failure starts no second run" success "[$TIMED_OUT,$BROKEN,$OPEN_CI]"
expect_queue 1 0 "a failure no job explains starts no second run" success "[$OPEN_CI]"
exit "$failed"
