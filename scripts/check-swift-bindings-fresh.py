#!/usr/bin/env python3.12
"""Fail when the committed Swift bindings differ from what uniffi-bindgen generates.

`bindings/swift/Sources/SCP/Internal/ScpBindings.swift` is the one UniFFI output the
repository tracks. UniFFI derives each `uniffi_<namespace>_checksum_<kind>_<name>`
constant from an exported item's FFI signature, and `uniffiCheckApiChecksums()` in
the generated Swift compares every one against the library at first use: one
mismatch makes the whole SDK `fatalError`. The CI jobs that compile Swift regenerate
the file first (`build-xcframework.sh --dev`), so none of them ever reads the
committed copy, and a copy that lags the Rust bridge passes every one of them.

Usage (from the repository root):
    check-swift-bindings-fresh.py --generated <file> [--committed <file>]
    check-swift-bindings-fresh.py --self-test --generated <file>

`--generated` names the Swift file `uniffi-bindgen generate --language swift` wrote
from a library built in the shipped configuration (the crate's default features,
which `build-xcframework.sh` builds without `--dev`). The check passes only when the
committed file is byte-identical to it. On a difference it reports, from the checksum
guards of both files, every exported item whose checksum differs, every item the
generator emits that the committed copy lacks, and every item the committed copy
carries that the generator no longer emits; a difference outside the guards is
reported as text drift. Byte equality decides the verdict; the classification only
tells the reader which kind of staleness it is.

`--self-test` runs the same comparison against four committed copies derived from the
generated file and requires each verdict: the generated file itself (passes), one
checksum value changed (fails as a checksum mismatch), one exported item's guard
removed (fails as an item the committed copy lacks), and one non-guard line changed
(fails as text drift).

To fix a failure, regenerate and commit the file; never edit it by hand, and never
commit the copy `build-xcframework.sh --dev` writes, which carries the `testing` surface:
REGENERATE below holds the commands.
"""

from __future__ import annotations

import argparse
import difflib
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

COMMITTED = Path("bindings/swift/Sources/SCP/Internal/ScpBindings.swift")

# One guard per exported item, in the form uniffi 0.29 emits inside
# `uniffiCheckApiChecksums()`:
#     if (uniffi_scp_ffi_uniffi_checksum_method_contexthandle_state() != 4611) {
GUARD = re.compile(
    r"^\s*if \((uniffi_\w+?_checksum_(?:func|method|constructor)_\w+)\(\) != (\d+)\) \{$",
    re.MULTILINE,
)

DIFF_PREVIEW_LINES = 40

REGENERATE = f"""
Regenerate the file from the bridge built with its default features (on Linux the
library is libscp_ffi_uniffi.so; under CARGO_TARGET_DIR read both paths there):
    cargo build -p scp-ffi-uniffi
    target/debug/uniffi-bindgen generate --library target/debug/libscp_ffi_uniffi.dylib \\
        --language swift --out-dir <dir>
    cp <dir>/scp.swift {COMMITTED}
Commit the result. `build-xcframework.sh --dev` builds the `testing` feature, so the
copy it writes is not the shipped surface and fails this check."""


@dataclass
class Verdict:
    """The comparison's result: `fresh` decides; the lists say why it is not."""

    fresh: bool
    changed: list[tuple[str, int, int]] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    text_drift: list[str] = field(default_factory=list)


def guards(text: str) -> dict[str, int]:
    """Every checksum guard in `text`, keyed by the checksum symbol."""
    found: dict[str, int] = {}
    for match in GUARD.finditer(text):
        symbol, value = match.group(1), int(match.group(2))
        if symbol in found:
            raise SystemExit(
                f"error: checksum guard {symbol} appears twice in one file"
            )
        found[symbol] = value
    return found


def non_guard_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if not GUARD.match(line)]


def compare(committed: str, generated: str) -> Verdict:
    if committed == generated:
        return Verdict(fresh=True)
    want = guards(generated)
    have = guards(committed)
    verdict = Verdict(
        fresh=False,
        changed=sorted(
            (s, have[s], want[s])
            for s in want.keys() & have.keys()
            if have[s] != want[s]
        ),
        missing=sorted(want.keys() - have.keys()),
        extra=sorted(have.keys() - want.keys()),
    )
    ours, theirs = non_guard_lines(committed), non_guard_lines(generated)
    if ours != theirs:
        verdict.text_drift = list(
            difflib.unified_diff(
                ours, theirs, "committed", "generated", lineterm="", n=1
            )
        )
    if not (verdict.changed or verdict.missing or verdict.extra or verdict.text_drift):
        # Only whitespace outside lines (a trailing newline, line endings) differs.
        verdict.text_drift = ["the files differ in line endings or the final newline"]
    return verdict


def report(verdict: Verdict, committed_path: Path) -> None:
    out = sys.stderr
    print(
        f"error: {committed_path} is stale: it differs from uniffi-bindgen's output.",
        file=out,
    )
    if verdict.changed:
        print(
            f"\n{len(verdict.changed)} checksum(s) differ; each one makes the Swift SDK "
            "fatalError at first use:",
            file=out,
        )
        for symbol, have, want in verdict.changed:
            print(f"  {symbol}: committed {have}, generated {want}", file=out)
    if verdict.missing:
        print(
            f"\n{len(verdict.missing)} exported item(s) the committed copy lacks:",
            file=out,
        )
        for symbol in verdict.missing:
            print(f"  {symbol}", file=out)
    if verdict.extra:
        print(
            f"\n{len(verdict.extra)} item(s) the committed copy carries that the bridge "
            "no longer exports:",
            file=out,
        )
        for symbol in verdict.extra:
            print(f"  {symbol}", file=out)
    if verdict.text_drift:
        shown = verdict.text_drift[:DIFF_PREVIEW_LINES]
        print(
            f"\ntext outside the checksum guards differs ({len(verdict.text_drift)} diff "
            f"lines, first {len(shown)} shown):",
            file=out,
        )
        for line in shown:
            print(f"  {line}", file=out)
    print(REGENERATE, file=out)


def check(committed_path: Path, generated_path: Path) -> int:
    verdict = compare(committed_path.read_text(), generated_path.read_text())
    if verdict.fresh:
        print(f"ok: {committed_path} matches uniffi-bindgen's output")
        return 0
    report(verdict, committed_path)
    return 1


def self_test(generated_path: Path) -> int:
    generated = generated_path.read_text()
    found = guards(generated)
    if not found:
        print(
            f"self-test error: {generated_path} holds no checksum guard",
            file=sys.stderr,
        )
        return 1
    symbol, value = next(iter(found.items()))
    guard_line = f"if ({symbol}() != {value}) {{"
    if generated.count(guard_line) != 1:
        print(
            f"self-test error: guard line for {symbol} not found once", file=sys.stderr
        )
        return 1

    stale_checksum = generated.replace(
        guard_line, f"if ({symbol}() != {value + 1}) {{", 1
    )
    # A copy generated before the bridge exported this item: its guard block is absent.
    block = re.compile(r"^\s*" + re.escape(guard_line) + r"\n.*\n\s*\}\n", re.MULTILINE)
    stale_binding, removed = block.subn("", generated, count=1)
    # A copy whose declarations lag while every checksum still matches.
    first_func = re.search(r"^(public )?func \w+", generated, re.MULTILINE)
    if removed != 1 or first_func is None:
        print(
            "self-test error: could not derive the stale-binding cases", file=sys.stderr
        )
        return 1
    stale_text = generated.replace(
        first_func.group(0), first_func.group(0) + "Renamed", 1
    )

    cases = (
        ("current binding", generated, lambda v: v.fresh),
        (
            "stale checksum",
            stale_checksum,
            lambda v: not v.fresh and v.changed == [(symbol, value + 1, value)],
        ),
        (
            "stale binding: exported item absent",
            stale_binding,
            lambda v: not v.fresh and v.missing == [symbol],
        ),
        (
            "stale binding: declaration differs",
            stale_text,
            lambda v: not v.fresh and bool(v.text_drift) and not v.changed,
        ),
    )
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name, committed, expected in cases:
            committed_path = Path(tmp) / "ScpBindings.swift"
            committed_path.write_text(committed)
            # The same entry point the real check runs, so the exit code is exercised too.
            code = check(committed_path, generated_path)
            verdict = compare(committed, generated)
            ok = expected(verdict) and (code == 0) == verdict.fresh
            print(f"self-test {'ok' if ok else 'FAILED'}: {name} -> exit {code}")
            failed += not ok
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--generated", type=Path, required=True)
    parser.add_argument("--committed", type=Path, default=COMMITTED)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if not args.generated.is_file():
        print(
            f"error: generated bindings not found at {args.generated}", file=sys.stderr
        )
        return 1
    if args.self_test:
        return self_test(args.generated)
    if not args.committed.is_file():
        print(
            f"error: committed bindings not found at {args.committed}", file=sys.stderr
        )
        return 1
    return check(args.committed, args.generated)


if __name__ == "__main__":
    sys.exit(main())
