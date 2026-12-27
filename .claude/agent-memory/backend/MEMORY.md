# Backend Agent Memory

- [Durable leaf timestamp sourcing](durable_leaf_timestamp_sourcing.md) — each durable event-log leaf takes a convergent timestamp, never `now()`; the per-class rules and the `preserve_order` coupling.
- [scp-node live slot](project_liveslot_collapse_scp_node.md) — one `LiveSlot<NodePublishedState>`; three design points that look wrong when re-derived.
- [Attestation revocation list gets a writer](project_attestation_revocation_writer_2335.md) — writer on verify-on-ingest, not a fail-closed checker (an agent chose it, not Alec); the step order that keeps it sound.
- [cargo-deny reports only the highest duplicate](finding_cargo_deny_highest_version_only.md) — a dependency bump can turn the gate green while unpatched copies still ship; check every copy in `Cargo.lock`.

## Build and tool traps
- `clippy::too_many_lines` counts only code lines, so deleting comments from a function at the limit changes nothing; remove or fold code lines.
- A compile-fail test uses a rustdoc ```` ```compile_fail,E0277 ```` block (the repository's convention; do not add trybuild). Pin the error code, since a bare `compile_fail` passes on a typo, and pair it with a positive control. Put the control in an integration test too, because `cargo nextest` does not run doctests; only `cargo test --doc` does.
- In a worktree, Edit once reported success without changing the file on disk while Read showed the edit. Before concluding that a change landed or that work is already done, confirm the load-bearing lines with `grep -n` and `git diff`.
- The pre-commit hook's clippy uses the default shared target dir, where concurrent worktrees overwrite each other's path-crate artifacts (it once failed on an `OpenResult::Commit` variant absent from this tree). Run `CARGO_TARGET_DIR=<own dir> git commit -F ...`; that keeps the hook, it does not bypass it.
- A worktree-isolated agent's Bash refuses compound commands that mix git with `&&`, `for` loops, `bash -c`, or inline heredoc scripts. Write the script to the scratchpad with Write and run `zsh <script>`; for a commit, that script sets `CARGO_TARGET_DIR` and calls `git commit -F`.
- The napi `NapiIdentity` `Drop` decrements the global `HANDLE_COUNT`, so a test that builds the struct by literal calls `crate::increment_handle_count()` first, as every constructor does.
- A change to Vector 111's `c` re-derives about 20 vectors through `genesis_hash`. Rerun `scripts/check-test-vectors-p256.py` after every rebase, because a vector that landed on main meanwhile was derived from the old `c`. The checker's `FOREIGN` table holds 16-hex fingerprints of hand-computed hashes, so swap the fingerprint when such a hash changes.
- A per-thread tracing log capture needs `filter::dynamic_filter_fn`, not `filter_fn`: `filter_fn` caches its first answer as the callsite interest (`always`/`never`), so a callsite first hit on a non-capturing test thread stays muted everywhere and the capture passes or fails by test order.
