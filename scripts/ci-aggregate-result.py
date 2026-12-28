#!/usr/bin/env python3
"""Decide whether a `ci` aggregate job passes.

`ci` is one status check this repository's ruleset requires, so `ci` decides
every merge. Before this script, that job compared each dependency's result
against two strings, `failure` and `cancelled`, and let every other value
through, which meant a `skipped` dependency and a `success` dependency produced
one verdict. A path filter that wrongly skipped a job, or a `changes` job that
failed and left every filtered job skipped, therefore reported a green merge
gate over work that never ran.

This script decides, per dependency, whether that dependency was SUPPOSED to
run, and requires `success` from every dependency that was. It reads that
supposed-to-run answer out of a workflow file itself — it evaluates each job's
own `if:` expression against a `changes` job's published filter outputs — so
no answer can drift away from a workflow, as a second hand-maintained copy of
a job list drifts.

Inputs:
  NEEDS_JSON         `toJSON(needs)` from a `ci` job: a map of job id to
                     {"result": ..., "outputs": {...}}.
  GITHUB_EVENT_NAME  whichever event triggered this run. A runner always sets
                     it, and this script requires it rather than defaulting it
                     to "": job cross-layer carries
                     `if: github.event_name == 'pull_request'`, so an empty
                     event name reads that condition as false and accepts a
                     skipped cross-layer on a pull request. Defaulting an
                     absent input is the same fail-open read that
                     `resolve_operand` refuses for an absent filter output.
  argv[1]            path to a workflow file (default .github/workflows/ci.yml).

Exit 0: every dependency that was supposed to run reported success.
Exit 1: a dependency failed, was cancelled, or skipped when it was supposed to
        run; or a workflow and this aggregate disagree about a job list.
Exit 2: a workflow carries an `if:` expression this evaluator cannot read, or
        that expression names a `changes` output that job never published.
        Teach this evaluator a new construct, or correct a stale output name —
        do NOT silence a job.
Exit 3: an input this script needs is absent or empty.
"""

from __future__ import annotations

import json
import os
import re
import sys

import yaml

AGGREGATE_JOB = "ci"
DRAFT_GATE_JOB = "check-draft"
FILTER_JOB = "changes"
# The one operand an `if:` reads from a job other than `changes`. The jobs that compile the
# tests docs-checks runs skip when it is 'true'. A docs-checks that published nothing leaves
# it empty, as in GitHub's own evaluation, and those jobs are then expected to run.
PROSE_PASSED = "needs.docs-checks.outputs.passed"

# A quoted literal operand.
_QUOTED = re.compile(r"^'([^']*)'$")


class Unreadable(Exception):
    """A workflow uses an `if:` construct this evaluator does not implement."""


def resolve_operand(token: str, outputs: dict[str, str], event_name: str) -> str:
    """Return a value from one side of a comparison, as a string."""
    token = token.strip()
    quoted = _QUOTED.match(token)
    if quoted:
        return quoted.group(1)
    if token in ("true", "false"):
        return token
    if token == "github.event_name":
        return event_name
    prefix = "needs.changes.outputs."
    if token.startswith(prefix):
        key = token[len(prefix) :]
        if key not in outputs:
            # A missing key is a typo or a renamed filter, and returning ""
            # for it would compare unequal to every literal, which silently
            # holds a job at `skipped` under a green aggregate forever.
            raise Unreadable(
                f"filter output {key!r}, which `{FILTER_JOB}` did not publish "
                f"(it published {sorted(outputs)})"
            )
        return str(outputs[key])
    if token == "github.event.pull_request.draft":
        # `main` returns on a draft before it reads a condition: check-draft skipped there.
        return "false"
    if token == PROSE_PASSED:
        return outputs[PROSE_PASSED]
    raise Unreadable(f"operand {token!r}")


# Tokens an `if:` expression may hold. Everything else, a unary `!` and a function
# call among them, is a construct this evaluator does not implement.
_TOKEN = re.compile(r"\s*(?:(?P<op>&&|\|\||==|!=|\(|\))|(?P<operand>'[^']*'|[A-Za-z_][\w.-]*))")


def tokenize(expression: str) -> list[tuple[str, str]]:
    """Split one `if:` expression into (kind, text) tokens, refusing any other text."""
    tokens: list[tuple[str, str]] = []
    position = 0
    stripped = expression.rstrip()
    while position < len(stripped):
        match = _TOKEN.match(stripped, position)
        if match is None or match.end() == position:
            raise Unreadable(f"expression {expression!r} at {stripped[position:]!r}")
        kind = "op" if match.group("op") else "operand"
        tokens.append((kind, match.group(kind)))
        position = match.end()
    if not tokens:
        raise Unreadable(f"empty expression {expression!r}")
    return tokens


def evaluate(expression: str, outputs: dict[str, str], event_name: str) -> bool:
    """Evaluate one job's `if:` expression.

    Grammar, which is exactly what this workflow uses today:

        disjunction := conjunction ( '||' conjunction )*
        conjunction := term ( '&&' term )*
        term        := '(' disjunction ')' | operand ( '==' | '!=' ) operand

    `&&` binds tighter than `||`, as it does in GitHub's expression language. Every
    comparison is evaluated, with no short-circuit, so an operand naming a filter
    output `changes` did not publish raises Unreadable whatever the other clauses
    answer: on a push run a `github.event_name != 'push' && (…)` condition would
    otherwise never read its filter outputs, and a renamed output would pass there
    unseen. Anything outside the grammar raises Unreadable, so a new construct
    stops this gate instead of being guessed at.
    """
    tokens = tokenize(" ".join(expression.split()))
    position = 0

    def peek() -> tuple[str, str] | None:
        return tokens[position] if position < len(tokens) else None

    def take() -> tuple[str, str]:
        nonlocal position
        token = peek()
        if token is None:
            raise Unreadable(f"expression {expression!r} ends early")
        position += 1
        return token

    def disjunction() -> bool:
        results = [conjunction()]
        while peek() == ("op", "||"):
            take()
            results.append(conjunction())
        return any(results)

    def conjunction() -> bool:
        results = [term()]
        while peek() == ("op", "&&"):
            take()
            results.append(term())
        return all(results)

    def term() -> bool:
        kind, text = take()
        if (kind, text) == ("op", "("):
            value = disjunction()
            if take() != ("op", ")"):
                raise Unreadable(f"expression {expression!r}: unbalanced parenthesis")
            return value
        if kind != "operand":
            raise Unreadable(f"expression {expression!r}: {text!r} where an operand belongs")
        operator = take()
        if operator not in (("op", "=="), ("op", "!=")):
            raise Unreadable(f"expression {expression!r}: {text!r} is not compared")
        right_kind, right_text = take()
        if right_kind != "operand":
            raise Unreadable(
                f"expression {expression!r}: {right_text!r} where an operand belongs"
            )
        left = resolve_operand(text, outputs, event_name)
        right = resolve_operand(right_text, outputs, event_name)
        return (left == right) if operator[1] == "==" else (left != right)

    value = disjunction()
    if peek() is not None:
        raise Unreadable(f"expression {expression!r}: unread text from {peek()[1]!r}")
    return value


def main() -> int:
    workflow_path = sys.argv[1] if len(sys.argv) > 1 else ".github/workflows/ci.yml"
    with open(workflow_path, encoding="utf-8") as handle:
        # libyaml's parser when PyYAML carries it: the ci-gate self-test starts this script
        # several hundred times, and the pure-Python parser is most of each run.
        workflow = yaml.load(
            handle, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        )
    jobs = workflow["jobs"]

    needs = json.loads(os.environ["NEEDS_JSON"])
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    if not event_name:
        print(
            "::error::GITHUB_EVENT_NAME is absent or empty. A job whose `if:` compares "
            "github.event_name — cross-layer compares it against 'pull_request' — would "
            "read that comparison as false, and this gate would then accept that job's "
            "skip. Refusing to judge any dependency without knowing which event ran."
        )
        return 3

    failures: list[str] = []

    # Drift guard. Every job a workflow defines must be a dependency of this
    # aggregate, or that job's failure never reaches a merge gate. Three
    # enforcement jobs (pyi-generated, construction-pattern, block-in-place)
    # were missing from a dependency list when this guard was written.
    defined = set(jobs) - {AGGREGATE_JOB}
    declared = set(needs)
    if defined != declared:
        for job in sorted(defined - declared):
            failures.append(
                f"{job}: defined in {workflow_path} but not a dependency of `{AGGREGATE_JOB}`"
            )
        for job in sorted(declared - defined):
            failures.append(
                f"{job}: a dependency of `{AGGREGATE_JOB}` but not defined in {workflow_path}"
            )
        for line in failures:
            print(f"::error::{line}")
        return 1

    draft_result = needs[DRAFT_GATE_JOB]["result"]
    filter_result = needs[FILTER_JOB]["result"]
    if draft_result == "skipped":
        # `changes` carries check-draft's `if:` rather than needing check-draft, so
        # both skip on a draft pull request. A `changes` that did not skip here means
        # the two conditions diverged, and a check-draft skip no longer proves the
        # run is a draft whose skipped jobs a merge cannot ride.
        if filter_result != "skipped":
            print(
                f"::error::{DRAFT_GATE_JOB} skipped but {FILTER_JOB} reported "
                f"{filter_result}: the two jobs carry one draft condition, so a "
                "skip of one without the other means their `if:` conditions diverged"
            )
            return 1
        print(
            f"`{DRAFT_GATE_JOB}` skipped: this pull request is a draft, so no CI job ran. "
            "GitHub blocks merging a draft, and a merge queue re-runs this workflow on "
            "a merge_group event, where this gate does apply."
        )
        return 0
    if draft_result != "success":
        print(
            f"::error::{DRAFT_GATE_JOB}: {draft_result} (this gate cannot trust any other result)"
        )
        return 1

    if filter_result != "success":
        print(
            f"::error::{FILTER_JOB}: {filter_result} — every path-filtered job skips when "
            "a filter job does not publish its outputs, so no other result is trustworthy"
        )
        return 1
    outputs = dict(needs[FILTER_JOB].get("outputs") or {})
    outputs[PROSE_PASSED] = ((needs.get("docs-checks") or {}).get("outputs") or {}).get("passed", "")

    for job_id in sorted(defined - {DRAFT_GATE_JOB, FILTER_JOB}):
        result = needs[job_id]["result"]
        condition = jobs[job_id].get("if")
        try:
            expected_to_run = (
                True
                if condition is None
                else evaluate(str(condition), outputs, event_name)
            )
        except Unreadable as unreadable:
            print(
                f"::error::{job_id}: this gate cannot read its `if:` condition ({unreadable}). "
                "A condition this gate cannot read is a job whose skip it cannot judge, so "
                "either teach scripts/ci-aggregate-result.py a construct it does not implement, "
                f"or correct a `{FILTER_JOB}` output name this condition names and that job "
                "does not publish."
            )
            return 2
        if result in ("failure", "cancelled"):
            failures.append(f"{job_id}: {result}")
        elif expected_to_run and result != "success":
            failures.append(
                f"{job_id}: {result} — its condition selected it to run "
                f"(if: {condition or 'always'}), so a non-success result is a gap in coverage"
            )

    if failures:
        for line in failures:
            print(f"::error::CI dependency did not pass: {line}")
        return 1

    ran = sum(1 for job_id in defined if needs[job_id]["result"] == "success")
    print(
        f"{ran} of {len(defined)} CI jobs succeeded; every job its condition selected reported success."
    )
    for job_id in sorted(defined):
        print(f"  {needs[job_id]['result']:>9}  {job_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
