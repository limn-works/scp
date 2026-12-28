# ADR-074: One Participant's Own Judgments Live in scp-participant

**Status:** Accepted 2026-12-28. Alec wrote "I explicitly told you that every second counts." about build-time savings that had been set aside, this split among them. Asked how the split is delimited, he wrote "Create a clear semantic name that makes it obvious what goes into which crate". The name and the rule below are Claude's answer to that. He then chose "Approve and merge when green" for the pull request and its two enforcement changes, the permitted-crate entry and the public `current_active`.

## Context

`scp-mls`, `scp-identity`, `scp-runtime-types` and `scp-runtime-core` all compile after `scp-protocol`, so each waits for all of it. Part of `scp-protocol` serves none of them: a participant uses it to judge something for itself or to keep its own records.

## Decision

A new crate, `scp-participant`, sits above `scp-protocol`. One question decides where code goes: **must every member of a context compute the same answer?**

- **Yes: `scp-protocol`.** Shared rules, wire formats and context state. If two members computed it differently, they would disagree about the context.
- **No: `scp-participant`.** One participant's own judgments and private records. Two members may differ and the context still works.

| Module | Crate | Answer to the question |
|---|---|---|
| `context::invitation` | participant | Each invitee decides whether to accept. |
| `context::outlets::integrity` | participant | Each caller decides whether an outlet still behaves as declared. |
| `trust::sybil` | participant | "Scoring algorithms are client policy", as the module states. |
| `trust::device_attestation`, `trust::renewal` | participant | A reader judges an attestation, and an owner produces or renews its own. |
| `provenance::evaluate` | participant | Each reader rates a record's quality. |
| `economy::estimate` | participant | A preview of a cost, not the charge. |
| `sync::alerts` | participant | Raised to the participant's own application. |
| `identity::private_state`, `identity::private_state_events`, `discovery::petnames` | participant | Private to one identity. |
| `sync::conflict_resolution`, `context::close`, `context::promotion` | protocol | Members must reach the same context state. |
| `envelope::chunk` | protocol | Sender and receiver share the format. |
| `context::outlets::summary`, `trust::ucan` | protocol | Members share the summary's shape and the capability stems. |

**Build order follows from the rule but does not decide it.** `scp-protocol` never depends on `scp-participant`. A runtime crate that needs one of these judgments may depend on `scp-participant`, which compiles beside `scp-mls`.

**One exception.** `trust::participation_seed` belongs in `scp-participant` by the rule. It stays in `scp-protocol` because its known-answer test seals with a fixed ephemeral key, through a helper that compiles only in `scp-protocol`'s own tests so that no other crate can reuse a key. Moving it needs a decision about that helper.

`crypto::anchored_key::current_active` becomes public, because the Play Integrity check reads it. It takes a `FreshState`, which only a freshness check builds, so a new caller cannot read a stale key through it.

## Consequences

- Paths under `scp_core` do not change. A crate that named one of these modules through `scp_protocol` now names `scp_participant`.
- `scp-participant` stays pure and synchronous. `check-protocol-deps.sh`, `check-protocol-sync.py`, `check-cross-layer.sh` and the `wasm32` compile cover it as they cover `scp-protocol`.
- `PERMITTED_CRATES` in `check-shipped-feature-graph.sh` and its copy in `ratchet/capability-impl-inventory.json` gain `scp-participant`. The code shipped before inside `scp-protocol`.
- On a 4-core Linux machine with rustc's four front-end threads, a crate that waits for `scp-protocol` waits about 10.4 s instead of 11.2 s, and `scp-protocol`'s own unit tests build in about 55 s instead of 60 s. Moving also the modules the runtime chain does not use but members must agree on would save about 1 s more. This record gives that up for a boundary with a meaning.
