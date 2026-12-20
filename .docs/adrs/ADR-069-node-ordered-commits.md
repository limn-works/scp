# ADR-069: Node-Ordered Commits

**Status:** Superseded by ADR-071 (2026-12-19). Accepted 2026-11-02 and superseded in full by ADR-071, a running context is its context's authority (`ADR-071-running-context-authority.md`). Git history on `main` keeps this record's accepted text.

**Supersedes:** ADR-067, Concurrent Commits and fork merge, in `phase-6.md`. ADR-067 stays superseded.

## What this record decided, and why it no longer holds

This record made a context's node its MLS Delivery Service. A node appended every submission to one chain, signed each chain entry and receipt under a per-context `context_key`, and held no MLS group secret. Members took the first valid Commit per epoch from that chain.

A node that cannot decrypt a Commit cannot refuse an invalid one or execute governance, and a node that signs a context's records acts in that context. Alec ruled that "nodes don't get identities and don't act" and that "The context is the engine for finalization". `05-contexts.md` §5.16 now states the replacing model: a running context holds its group secrets, orders and signs under its operators' host keys, and a node holds no key of a context.

**Do not build:** a node that orders, admits, refuses or signs a context's traffic; a `context_key`, `ContextOperatorBinding` or `ContextNodeAddress`; a "first valid Commit in a chain" rule; an external re-seat.

## Decision

This record's nine decisions, each with where it went:

1. The node orders as Delivery Service, holding no group secret: replaced by a running context that orders and holds its secrets (ADR-071 decision 3).
2. Priority classes outside the MLS message: survives with classes Remove, re-join and arrival, decided by a Commit's proposals (`05-contexts.md` §5.16.2 item 1). **Amendment (2026-12-19):** one Commit outranks every class: after a host-change or move record, the first Commit is the context leaf's Replacement, and a running context refuses a member Commit for that epoch with reason 1 (`05-contexts.md` §5.16.3, "Replacement").
3. The first valid Commit per epoch merges: replaced; a running context appends one Commit per epoch and refuses every other.
4. A committer merges its own Commit at its receipt's position: survives (`05-contexts.md` §5.16.7, "What it never finalizes").
5. Conflicts are serial in chain order, with the `member:X` conflict key: survives (`07-trust-validation-and-capabilities.md` §7.3.1.1).
6. The governance block has four body items: survives.
7. No merge state: survives.
8. The external re-seat as a re-join Commit: replaced by the re-seat of `05-contexts.md` §5.16.7 "Re-seat"; every external Commit is refused (`09-security-model.md` §9.7.1, "No external Commit").
9. Verdicts read no clock: survives as a requirement; `00-open-questions.md` keeps open how SCP meets it under openmls's lifetime check.

ADR-071's section "What this record replaces" carries this list with its reasons.
