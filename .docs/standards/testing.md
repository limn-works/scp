# Testing

The root `AGENTS.md` change protocol requires a test for every behavior this standard says gets a test, and an update to every test a change breaks. This standard decides which behavior gets a test and what makes a test useful. Each language standard in `.docs/standards/` (`rust.md`, `python.md`, `typescript.md`, `kotlin.md`, `swift.md`, and the others named `<language>.md`) says how to write and run a test in its language. The test-quality reviewer (`.claude/agents/test-quality-reviewer.md`) reviews tests against this standard.

## A useful test

**Criterion:** a test is useful only when all four conditions hold.

1. **It reaches the code under test through the entry point a real caller uses.** The test does not reach that code through a fake, a testing hook, or a test-only helper. A fake may stand in for a collaborator outside the code under test, such as the host side of a bridge callback. A test-only helper may build the test's setup, such as the in-memory identity that the fixtures in `python.md` and `swift.md` create through a `testing` build. Every such construct stays off production paths, as the root `AGENTS.md` tenet "No dev/test-only stand-ins in production" and `sdk-common.md` §No dev/test-only stand-in may mask a missing production implementation require.
2. **One production edit to the behavior its name states turns it red, and no other test catches that edit.** You can name the edit. A test that no edit can fail, a test that fails on the same edits as another test, and a test that also fails for a reason its name does not state add nothing. A rejection test meets this condition only when its input breaks exactly one check; `.docs/lessons/new-precondition-makes-rejection-tests-vacuous.md` shows how a new precondition breaks that, and how running the mutation catches it.
3. **Its expected value comes from outside the code under test.** The source is a spec vector, an RFC value, a Wycheproof case, or a literal derived by an independent computation. A value copied from the code's own output, or computed by running the production algorithm again, fails together with the code.
4. **It gives the same result on every run.** The result does not depend on the thread scheduler, the wall clock, test order, or uncontrolled random input.

**Indicators, not the criterion.** The tables below list common cases, so a writer or a reviewer finds the answer for those cases quickly. The criterion decides every case, including a case that matches no row.

## What gets a test

| The change | Test? | Where and what shape |
|---|---|---|
| A spec MUST, a security check, or a fail-closed path (authorization, crypto validation, key destroy, a capability whose production backend is absent) | Yes, one per invariant | In the layer that owns the invariant, and in each boundary that transforms the data on its way through. A fail-closed path asserts the typed error or the absent state that `sdk-common.md` §No dev/test-only stand-in may mask a missing production implementation names |
| A spec vector or a wire format | Yes, once | A known-answer test in the owning crate; a bridge gets one only when the bridge re-encodes the data |
| A bug fix | Yes | A regression test that reproduces the bug and fails without the fix |
| An error-code mapping across an FFI bridge | Yes, one table test per bridge | Not one test per code per call site |
| A secret-redaction guarantee (`Debug`, logs, zeroization) | Yes | The guarantee is a security invariant, although the code looks trivial |
| A hand-written wrapper that passes data to a bridge | Yes, one per wrapper | Call the real bridge with a different value for each argument, and check that each value and the error code arrive unchanged |
| A race or ordering guarantee | Only with a forced interleaving | A test hook or a barrier forces the order; nobody writes a test that relies on the scheduler |
| A refactor or a docs change with no behavior change | No new test | The existing tests still pass |
| A change that deletes code | No new test | The same change deletes every test, gate assertion, and capability-matrix row that exists only for the deleted code. Alec, 2026-11-01: "If the code that the tests pertain to is getting deleted, then delete the tests." Weakening an assertion over code that remains still needs a human's approval, as the root `AGENTS.md` enforcement-file rule states |

## What does not get a test

Each row fails the numbered condition in its last column. Delete such a test when you find one, with two exceptions. A test in a file the root `AGENTS.md` lists as an enforcement file needs a human's approval before you delete it. A test that references a symbol without calling it gets the fix the root `AGENTS.md` failure-mode list gives: call the function with real arguments, or leave the assertion `#[ignore]` until the wiring lands.

| The test | Condition it fails |
|---|---|
| Checks what a fake or test double does, not what production does | 1 |
| Exercises a testing hook or a test-only helper instead of the production entry point | 1 |
| Computes its expected value by running the production algorithm again | 3 |
| Compares a constant to its own literal | 3 |
| Repeats a known-answer vector in a layer that passes the bytes through unchanged | 2 |
| Repeats an error-code check for each call site when one table test per bridge covers that mapping | 2 |
| Tests a third-party library's own property, such as ECDH symmetry or a round trip through a `serde` derive | 2 |
| Can never fail, such as `assert_ne!` on two independently random values | 2 |
| Checks that a symbol exists, as `let _ = function_name;` does | 2 |
| Checks that deleted code is gone | 2 |
| Checks which internal calls the code under test makes, or their order | 2 |
| Covers a getter, a setter, a `Default` impl, or a field accessor with no logic | 2 |
| Checks log text, human-readable error wording, or `Debug` output of a non-secret type | 2 |
| Checks a rule that a CI gate or lint already enforces, when that gate has a case that must fail | 2 |
| Relies on the thread scheduler or the wall clock to hit a race | 4 |
| Covers a wrapper that UniFFI or napi-rs generates | 2 |

## Weak tests

A weak test reaches production code, but its assertion cannot catch the defect the test exists to catch. Strengthen a weak test when the spec, an ADR, a standard, or a security invariant requires the property it targets. Delete the test when nothing requires that property.

| Weak test | Why it misses the defect | Strengthen by |
|---|---|---|
| Asserts whatever the code outputs today, with no expected value from outside the code | It passes on a wrong output, and it fails on any change, including a correct one | Taking the expected value from the spec, an RFC, or an independent derivation |
| Asserts a property the type or the construction already guarantees, such as the length of a `[u8; 64]` | No production edit can make it fail | Deleting it |
| Asserts a property no caller or spec depends on, such as map iteration order | A failure would not signal a defect | Deleting it |
| Asserts only `is_err`, only the error variant, only `is_some`, or only `len() > 0` | A different error, or a wrong value, passes the same assertion | Asserting the error code the spec defines, or the exact value |
| Reaches the error through a check earlier than the one under test, such as a point-at-infinity test whose one-byte input fails the length check first | Deleting the check under test leaves the test green | Choosing an input that passes every earlier check, and deleting the check under test once to confirm that the test goes red |
| Round trip with no known answer: encode then decode, or sign then verify with the same code | A symmetric bug in both halves passes | Adding a fixed vector for one direction. `rust.md` §Property-based testing (proptest) requires a round-trip proptest for each operation it lists; keep that proptest and add the vector beside it |
| Checks that a validator accepts valid input and never that it rejects invalid input | A validator that accepts everything passes | Adding a rejection row for each rule the validator enforces |
| Uses one identity, one context, or one epoch where the defect needs two | Destroying the wrong identity, or ignoring the context, passes | Adding a second instance and asserting that it is untouched, or that it differs |
| Gives distinct arguments the same value | Swapped or dropped arguments pass | Giving each argument a distinct value |
| Asserts the canned value a fake returned | The production code the test claims to cover never ran | Driving the production path with the fake only on the far side of the boundary |
| Holds its assertion inside a loop or an `if let` that may not run | The test passes with zero assertions run | Asserting the collection's length, or unwrapping the match, before the assertion |
| Checks only that a derivation is deterministic | A deterministic wrong derivation passes | Adding a known-answer vector |
