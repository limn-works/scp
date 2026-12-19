# ADR-051: Causal-DAG Application-Event Ordering

**Status:** Superseded by ADR-071 (2026-12-19). Accepted 2026-06-19 and amended by ADR-069 on 2026-11-02; superseded in full by ADR-071, a running context is its context's authority (`ADR-071-running-context-authority.md`). No merged spec depends on any section of this record: `07-trust-validation-and-capabilities.md` §7.3.7 and `09-security-model.md` §9.8.3 and §9.9.3 now carry what replaced each section. Git history on `main` keeps this record's accepted text.

## What this record decided, and why it no longer holds

No party held one order of a context's application messages, so this record ordered them by a causal DAG: each message carried hashes of the heads its author had seen (§1), members linearized the DAG by canonical leaf hash (§2), no sequencer ordered anything (§3), offline branches merged on reconnection (§4), and checkpoints compared Merkle roots at equal frontier roots (§5). Its §6 kept rate limiting as each member's local throttle and made a durable suspension a governance commit, because no convergent clock existed.

A running context now orders every application message in arrival order, and a member derives no message order of its own (`05-contexts.md` §5.16.2 item 2; `09-security-model.md` §9.8.3). §1 to §5 therefore have nothing left to order.

**Do not build:** causal head references in a message, DAG linearization, a `frontierRoot` field, an `SCP-CHECKPOINT-V2` preimage carrying one, or any message order a member derives.

## Where each section went

- §1 to §5: replaced by `05-contexts.md` §5.16.2 item 2.
- §6, velocity as local flow control and a suspension as a governance commit: replaced by `07-trust-validation-and-capabilities.md` §7.3.7, "Where consequences run". A running context evaluates every consequence rule (`05-contexts.md` §5.16.2 item 5). How a member verifies a consequence whose trigger is a sender's rate is open (`00-open-questions.md`, "Rate-triggered consequences"), and until that question is settled no running context executes a rate-triggered consequence and a declared rate rule has no effect.
- Implementation step 1, excluding application events from the commit-ordered log as local `ContextEvent`s with `anchored=false`: replaced by `09-security-model.md` §9.8.3 and the §9.9.3 convergent-log requirement. Application events stay local `ContextEvent`s outside the Merkle log, and their order is their running context's chain order.

**Do not build** a re-entry of application events into the canonical log, an `anchored` flag that waits on this record, or a per-member rate throttle that proposes a suspension.
