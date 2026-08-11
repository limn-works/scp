# A ruling recorded only in an issue comment is a ruling that will be lost

**Recorded:** 2026-08-10. **Evidence:** issues #2135, #2284, #2295; Discussion #2139; ADR-063.

## What happened

On **2026-07-14** the maintainer settled a hard protocol guarantee: access to content served by a self-hosting node always affords pulling it as provenance-bearing data, verifiable against the author's DID, with **no operator opt-out**.

The ruling was written to exactly one place — a comment on GitHub issue **#2135**. Thirty-eight minutes later that issue was closed `NOT_PLANNED`, under a title describing a delegated-`#agent` plan that **the very comment thread carrying the ruling had explicitly withdrawn**. It was re-recorded in Discussion **#2139**, which is invisible to issue-based burndown.

**Four weeks later**, on 2026-08-10, an agent independently rediscovered the underlying defect and filed issue **#2284**, stating that the requirement *"exists in no spec, ADR, story, or issue"* and that the work was *"blocked on a design decision that was raised on 2026-07-14 and never resolved."*

It **had** been resolved — that same night, by the maintainer. The work sat blocked for a month on a question that already had an answer.

## Why ordinary care did not prevent it

Nobody was careless. Each step was locally reasonable:

- The ruling *was* written down — in the thread where the conversation happened, which is where writing things down normally belongs.
- The issue *was* closed correctly — its titled plan really had been withdrawn, so `NOT_PLANNED` was accurate for the title.
- The closing comment *did* warn readers, and even flagged that parts of the thread were not decided.
- The Discussion *was* created specifically to preserve the context.

The failure is compositional. A closed issue is archived under its **title**, and the title described the withdrawn plan, not the surviving ruling. Nothing in the system separates "the plan this issue was named for is dead" from "a decision made in its comments is alive."

## The rules this yields

1. **A ruling is not recorded until it is in `.docs/`.** Issue comments, PR descriptions, and Discussions are conversation, not artifacts. The repo already says *"Artifacts are the system of record. If an agent can't find it, it doesn't exist"* — this is what violating it costs.
2. **Write the artifact in the same turn as the ruling.** Not "next session," not "when the work starts." The gap between the ruling and the artifact is the entire window in which it can be lost, so make it zero.
3. **When closing an issue whose comments contain a live decision, extract the decision first.** Open a correctly-titled successor that carries it, and cross-link. A `NOT_PLANNED` close under a stale title buries whatever is underneath it.
4. **Titles are the index of closed work.** A title that misdescribes its own thread makes everything in that thread unfindable, because search and burndown see titles, not comment bodies.
5. **Discussions do not appear in issue-based burndown.** Consolidating an issue into a Discussion moves it *out* of the tracking system. If something must stay actionable, it needs an issue.
6. **A PR-description bullet tracks nothing.** Once the PR merges, "Follow-ups (deliberately not fixed here)" is inert prose in a closed artifact. This same investigation found ADR-062's open prove-absence gap cited as *"tracked as #2292's follow-up 1"* — #2292 is a merged PR, and the gap was tracked by nothing.

## The second-order lesson, which is the sharper one

ADR-063 — written to repair this exact failure — initially founded its own central premise on an unsourced quotation attributed to a conversation, with its only durable record being a third-person transcription in a thread whose status header reads *"no conclusions are asserted here."* An adversarial review caught it.

**An artifact that records a lost ruling must state how strong its own provenance is.** "The maintainer decided X" and "an agent's transcription says the maintainer decided X" are different claims, and the difference is exactly what went wrong in the first place. Where the chain is thin, say so in the artifact and get the first written statement confirmed — do not launder a recollection into a citation.

## Related

- ADR-063 (`.docs/adrs/ADR-063-provenance-bearing-projection.md`) — §Status carries the provenance-honesty note; §Context narrates the loss.
- The standing rule in `CLAUDE.md` that rulings reach an artifact immediately. This case is why it exists, and evidence that stating it is not sufficient on its own.
