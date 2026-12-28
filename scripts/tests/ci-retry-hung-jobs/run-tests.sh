#!/usr/bin/env bash
# Runs scripts/ci-retry-hung-jobs.py against a stub `gh` that serves one run's jobs and
# their annotations, keeps issues, and records whether a re-run was asked for. The two GitHub messages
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
elif "repos/o/r/issues" in sys.argv or re.match(r"repos/o/r/issues[?/]", path) or any(
    a.startswith("repos/o/r/issues/") for a in sys.argv
):
    # An issue is a file holding its title, body and comments.
    store = f"{work}/issues.json"
    issues = json.load(open(store)) if os.path.exists(store) else []
    fields = dict(a.split("=", 1) for a in sys.argv if re.match(r"(title|body)=", a))
    target = next(a for a in sys.argv if a.startswith("repos/o/r/issues"))
    comments = re.match(r"repos/o/r/issues/(\d+)/comments", target)
    if "POST" not in sys.argv:
        found = issues[int(comments[1])]["comments"] if comments else issues
        print(json.dumps(found))
        sys.exit()
    if os.path.exists(f"{work}/refuse"):
        os.remove(f"{work}/refuse")
        sys.exit("gh: API rate limit exceeded for installation (HTTP 403)")
    if comments:
        kept = issues[int(comments[1])]["comments"]
        kept.append({"id": len(kept), "body": fields["body"], "user": {"login": "github-actions[bot]"}})
        print(json.dumps(kept[-1]))
    else:
        issues.append({"number": len(issues), "comments": [], **fields})
        print(json.dumps(issues[-1]))
    json.dump(issues, open(store, "w"))
elif path == "repos/o/r/actions/workflows/ci.yml/runs?event=workflow_dispatch&head_sha=s1":
    print(json.dumps({"workflow_runs": [{"id": 8}] if os.environ["STUB_SECOND"] != "none" else []}))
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
    rows = [{"id": n, "name": j[0], "conclusion": j[1], "html_url": f"https://example.com/7/{n}"}
            for n, j in enumerate(jobs)]
    print(json.dumps({"jobs": rows[(page - 1) * 30 : page * 30]}))
elif match := re.fullmatch(r"repos/o/r/check-runs/(\d+)/annotations", path):
    print(json.dumps([{"message": m} for m in jobs[int(match[1])][2:]]))
elif path == run:
    print(json.dumps({"head_repository": {"full_name": "o/r"}, "head_branch": "a/b",
                      "name": os.environ.get("STUB_WORKFLOW", "CI"), "head_sha": "s1", "html_url": "https://example.com/7"}))
elif path == "repos/o/r/git/ref/heads/a/b":
    print(json.dumps({"object": {"sha": os.environ["STUB_HEAD"]}}))
else:
    sys.exit(f"unexpected call: {sys.argv}")
STUB
chmod +x "$WORK/bin/gh"

failed=0
# expect <reruns> <what> <head sha> <jobs JSON: [name, conclusion, annotation...]>
expect() {
    rm -f "$WORK/rerun" "$WORK/issues.json"
    local out reruns=0
    out=$(PATH="$WORK/bin:$PATH" STUB_WORK="$WORK" STUB_HEAD="$3" STUB_JOBS="$4" GITHUB_REPOSITORY=o/r \
        CI_RETRY_POLL_SECONDS=0 python3 "$ROOT/scripts/ci-retry-hung-jobs.py" 7 2>&1) || { echo "FAIL: $2: $out"; failed=1; return; }
    [[ ! -f $WORK/rerun ]] || reruns=$(wc -c < "$WORK/rerun" | tr -d ' ')
    [[ $reruns == 0 || -f $WORK/issues.json ]] || { echo "FAIL: $2: no record of the re-run"; failed=1; return; }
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
    rm -f "$WORK/rerun" "$WORK/reads" "$WORK/issues.json"
    local out rc=0 runs=0
    out=$(PATH="$WORK/bin:$PATH" STUB_WORK="$WORK" STUB_SECOND="$4" STUB_JOBS="$5" GITHUB_REPOSITORY=o/r \
        GITHUB_REF=refs/heads/q GITHUB_SHA=q1 BASE_SHA=b1 CI_RETRY_POLL_SECONDS=0 \
        python3 "$ROOT/scripts/ci-retry-hung-jobs.py" --in-queue 7 2>&1) || rc=$?
    [[ ! -f $WORK/rerun ]] || runs=$(wc -c < "$WORK/rerun" | tr -d ' ')
    [[ ! -f $WORK/issues.json ]] || { echo "FAIL: queue: $3: job ci wrote an issue, which its token may not"; failed=1; return; }
    if [[ $rc == "$1" && $runs == "$2" ]]; then echo "PASS: queue: $3"; else echo "FAIL: queue: $3: exit $rc, $runs runs; $out"; failed=1; fi
}

OPEN_CI='["ci",null]'
expect_queue 0 1 "a hang passes when the second run passes" success "[$TIMED_OUT,$OPEN_CI]"
expect_queue 1 1 "a hang fails when the second run fails" failure "[$TIMED_OUT,$OPEN_CI]"
expect_queue 1 1 "a hang fails when the second run never starts" none "[$TIMED_OUT,$OPEN_CI]"
expect_queue 1 0 "a real failure starts no second run" success "[$TIMED_OUT,$BROKEN,$OPEN_CI]"
expect_queue 1 0 "a failure no job explains starts no second run" success "[$OPEN_CI]"

# expect_issues <what> <issues as "title:comments", one a line> <second run's conclusion, or
# none> <jobs JSON>...: each jobs JSON is one merge-queue run, in order. `refuse` before one
# makes GitHub refuse its first write, and `docs` makes it a run of another workflow.
expect_issues() {
    rm -f "$WORK/issues.json"
    local what="$1" want="$2" second="$3" out got
    shift 3
    local workflow=CI
    for jobs in "$@"; do
        case "$jobs" in
            refuse) touch "$WORK/refuse"; continue ;;
            docs) workflow="SDK Docs"; continue ;;
        esac
        out=$(PATH="$WORK/bin:$PATH" STUB_WORK="$WORK" STUB_SECOND="$second" STUB_JOBS="$jobs" STUB_WORKFLOW="$workflow" GITHUB_REPOSITORY=o/r \
            CI_RETRY_POLL_SECONDS=0 python3 "$ROOT/scripts/ci-retry-hung-jobs.py" --record-queue 7 2>&1) ||
            { echo "FAIL: record: $what: $out"; failed=1; return; }
    done
    got=$(python3 -c 'import json, os, sys
path = sys.argv[1]
for i in json.load(open(path)) if os.path.exists(path) else []:
    print(i["title"], len(i["comments"]), sep=":")' "$WORK/issues.json")
    [[ ! -e $WORK/refuse ]] || { echo "FAIL: record: $what: the stub refused no write"; failed=1; }
    if [[ $got == "$want" ]]; then echo "PASS: record: $what"; else echo "FAIL: record: $what: got $got; $out"; failed=1; fi
}

LOG="CI jobs that hung and ran again"
REPEAT="CI job hangs repeatedly: CI / wasm"
PASSED_CI='["ci","success"]'
expect_issues "a first hang is logged and opens no issue of its own" "$LOG:1" success "[$TIMED_OUT,$PASSED_CI]"
expect_issues "a second hang opens the job's issue" "$LOG:2
$REPEAT:0" success "[$TIMED_OUT,$PASSED_CI]" "[$TIMED_OUT,$PASSED_CI]"
expect_issues "a third hang comments on the job's issue" "$LOG:3
$REPEAT:1" success "[$TIMED_OUT,$PASSED_CI]" "[$TIMED_OUT,$PASSED_CI]" "[$TIMED_OUT,$PASSED_CI]"
expect_issues "two different jobs that hang are no repeat" "$LOG:2" success \
    "[$TIMED_OUT,$PASSED_CI]" "[${TIMED_OUT/wasm/docs},$PASSED_CI]"
expect_issues "a third hang after a write GitHub refuses once is recorded" "$LOG:3
$REPEAT:1" success "[$TIMED_OUT,$PASSED_CI]" "[$TIMED_OUT,$PASSED_CI]" refuse "[$TIMED_OUT,$PASSED_CI]"
expect_issues "jobs of one name in two workflows are no repeat" "$LOG:2" success \
    "[$TIMED_OUT,$PASSED_CI]" docs "[$TIMED_OUT,$PASSED_CI]"
expect_issues "a job that loses its machine twice is no repeat" "$LOG:2" success "[$LOST,$PASSED_CI]" "[$LOST,$PASSED_CI]"
expect_issues "a run that started no second run is not logged" "" none "[$TIMED_OUT,$PASSED_CI]"
expect_issues "a run a person started again by hand is not logged" "" success "[$PASSED_CI]"
exit "$failed"
