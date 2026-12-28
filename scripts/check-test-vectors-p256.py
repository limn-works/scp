#!/usr/bin/env python3.12
"""Fails when spec 25 or a Rust vector test drifts from the vector generator.

`.docs/specs/25-test-vectors.md` §25 states that `scripts/gen-test-vectors-p256.py`
produces every keyed byte the section prints. This check runs the generator and
enforces two inclusions:

1. Every hexadecimal value the generator emits under a `--- §25... ---` section
   appears in spec 25. The comparison removes whitespace and ignores case,
   because the spec wraps long values across lines. Sections without a `§25`
   heading hold values another file owns (the scp-client-wasm cross-target
   golden), so this check does not read them.
2. Every hexadecimal run of 32 or more characters that spec 25 prints (lines of
   bare hexadecimal joined into one run, and inline tokens) appears in the
   generator's output. Inclusion 1 alone misses a changed byte in a value the
   spec also prints inside a longer preimage; this direction catches it. The
   vectors in `NOT_GENERATED` are exempt, because spec 25 states that no script
   produces their bytes.
3. Every hexadecimal string literal of 32 or more characters in a Rust vector
   file appears in the generator's output, so a Rust test cannot assert a byte
   string the generator no longer produces. Spec 25 printing a value is not
   enough: check 2 exempts `NOT_GENERATED` vectors and skips `0x`-prefixed
   tokens, so a value the spec prints can still be one no generator emits. A Rust vector file is
   any tracked `.rs` file that cites spec 25 (`§25`, `25-test-vectors` or
   `spec 25`), found by `git ls-files`, so a new or renamed file joins the scan
   without an edit here. Adjacent pieces of one `concat!` and the lines of one
   backslash-continued string join into one literal first. A literal from another
   source (an RFC vector, a curve constant, a golden this check does not own)
   in such a file is declared in `FOREIGN` under its file with that source.
   Any other tracked `.rs` file that holds a value spec 25 prints or the
   generator emits under a `§25` section must cite spec 25, so that the scan
   follows it; `WELL_KNOWN` hashes are exempt.

4. Vector 70's bridge target is the identity routing ID of
   `10-infrastructure-and-self-hosting.md` §10.12.4.1 over Vector 41's
   identifier: this check recomputes `SHA-256("scp:did:" || identifier)` from
   the `vector_41.identifier` the generator emits and compares it with
   `push.bridge_target`. It also fails when the generator emits any Vector 48
   entry field other than `id`, `type` and `serviceEndpoint`, because
   `03-identity.md` §3.10.13 gives every entry those three strings and nothing
   after them. Inclusions 1 and 2 compare the generator with the spec and
   so pass a value the generator itself computed wrongly, as it did when it
   hashed the identifier before Vector 41 had set it.

5. Vector 49 is the node-list record of `09-security-model.md` §9.6.3, whose
   entries are URLs and nothing else: this check fails when the generator
   emits a `vector_49` label naming a field of the withdrawn layout, whose
   entries carried node bindings (`binding`, `possession`, `operator_sig`,
   `url_hash`, `governor`), and when it emits no `vector_49` label at all.
   Inclusions 1 and 2 would pass such a field, because the spec could print
   it too.

6. The generator emits the canonical hash and the signature of Vector 148,
   the ten-field `"SCP-BROADCAST-ENVELOPE-V1:"` preimage, and of Vector 149,
   the six-field `"SCP-KEY-DESTRUCTION-V1:"` preimage, both forms
   (`09-security-model.md` §9.5.2). Inclusions 1 and 2 pass a generator run
   that dropped a vector together with the spec text that printed it; this
   check names the preimages that must stay pinned. Vectors 151 and 152, the
   `"SCP-BROADCAST-EPOCH-ADVANCE-V1:"` preimage with and without
   `drop_event` (`05-contexts.md` §5.14.8), are pinned the same way.

7. The absent-field forms of `09-security-model.md` §9.5.1 are recomputed
   here, from `hashlib.sha256(b"\x00")`, never read from the generator:
   Vector 4's bare sentinel and its prefixed form `BE32(32) || SHA-256(0x00)`;
   Vector 34's absent `evidence`, the prefixed form, followed by the
   `issued_at` 1700000000 and the bare absent `expires_at`; and Vectors 151
   and 152, one preimage up to its last 32 bytes, which are the emitted
   `drop_event` in 151 and the bare sentinel in 152. Inclusions 1 to 3 pass
   a generator whose absent form is wrong, because the spec and the Rust
   tests copy its output.

8. Each vector number heads one section of spec 25: two `### Vector N`
   headings, or bold `**Vector N:` lines, with one N fail, because a
   citation of "Vector N" then names two sets of bytes and checks 1 to 3,
   which compare values, not numbers, pass both.

9. The composite signature fixture (§25.1) is the file the generator
   writes: this check hashes `tests/conformance/vectors/composite_signatures.json`
   and compares the digest with the `composite_signatures.sha256` the
   generator emits, and parses the file to require exactly
   `composite_signatures.count` entries, each a 4,732-byte signature field
   whose `BE16` length is at most 4,730 and whose fill is zero. The Rust tests
   verify the printed signatures from this file, so a stale file would let a
   test verify a signature the generator no longer prints.

The check fails when either inclusion finds no candidate at all, so an empty
generator run or a renamed test file cannot pass it.

Usage, from the repository root:

    python3.12 scripts/check-test-vectors-p256.py              # real scan
    python3.12 scripts/check-test-vectors-p256.py --self-test  # must-fail cases
    python3.12 scripts/check-test-vectors-p256.py --self-test --scan  # both, on one generator run

With TEST_VECTORS_DIR set, the generator's output is kept in that directory under the
digest of the generator's source, and read from there when it is present.
"""

from __future__ import annotations

import functools
import hashlib
import os
import pathlib
import re
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "scripts" / "gen-test-vectors-p256.py"
SPEC = ROOT / ".docs" / "specs" / "25-test-vectors.md"
CITES_SPEC_25_RE = re.compile(r"§25\b|25-test-vectors|[Ss]pec 25\b")
# Hashes a file can hold for reasons of its own that spec 25 also prints.
WELL_KNOWN = frozenset(
    hashlib.sha256(data).hexdigest() for data in (b"", b"hello world")
)
# Hex literals in Rust vector files that belong to another source, keyed by
# file, as the first 16 hex digits of SHA-256 over the lowercase literal.
FOREIGN: dict[str, tuple[str, frozenset[str]]] = {
    "crates/scp-client-wasm/tests/cross_target_determinism_kat.rs": (
        "cross-target goldens: leaf hashes, Merkle root, MLS, relay, pseudonym",
        frozenset(
            {
                "00e7c4577296bec3",
                "07a396c4d0b28c65",
                "1c95cfdc55ee9285",
                "4c2947a545bcc59e",
                "5b7633116204755d",
                "851b4a1b9770af45",
                "8c32ff1934a418a3",
                "a74b61701dcecfb1",
                "dace0c2cb9e1cc59",
                "dd3b620445da43ab",
                "f671aa64de5b8371",
                "fb2fbe4336c92309",
            }
        ),
    ),
    "crates/scp-client-wasm/tests/pseudonym_cross_target_kat.rs": (
        "Vector 58's pseudonym preimages, which spec 25 states no script generates",
        frozenset({"4d61919cc6c61257", "66d11a29cd90b328"}),
    ),
    "crates/scp-crypto/tests/test_vectors.rs": (
        "Vector 153, RFC 10073 Appendix E (lamps-wg/draft-composite-sigs f0627ab)",
        frozenset(
            {
                "b14b86bb74590671",
            }
        ),
    ),
    "crates/scp-platform/src/headless_backup/bip39.rs": (
        "the Trezor BIP39 reference vectors (python-mnemonic vectors.json)",
        frozenset(
            {
                "5203dedfc902da09",
                "6c5409d2a389a0c8",
                "6d6ae2f272b57e37",
                "fa125f32113aaf0f",
            }
        ),
    ),
    "crates/scp-protocol/src/context/group_context_extension.rs": (
        "the root 0xFF02 canonical-bytes test value, whose form differs from spec 25 Vector 111",
        frozenset({"e6ff617068293ec4"}),
    ),
    "crates/scp-protocol/src/context/params.rs": (
        "ContextParams::TEST_METADATA_KEY, the for_test fixture's context metadata key",
        frozenset({"098092733757e581"}),
    ),
    "crates/scp-protocol/src/context/params/wire/tests.rs": (
        "ContextParams::TEST_METADATA_KEY, the for_test fixture's context metadata key",
        frozenset({"098092733757e581"}),
    ),
    "crates/scp-crypto/src/p256.rs": (
        "RFC 6979 A.2.5, RFC 7515 A.3, the ECDH vector, P-256 constants",
        frozenset(
            {
                "4d37a4137ed3b110",
                "52999df7f5debdae",
                "5615a2afcabb5928",
                "785dffa23ca4f1a3",
                "79e7728452d0a1cf",
                "7ae817c4e4ae17ae",
                "7bbdeccd628cab5d",
                "8cd3046264c9ea41",
                "b0d0fd417639c6ea",
                "be116a583c659993",
                "c5ab11629cee7222",
                "cc1e6dfb80a23a86",
                "d6018fc8bcfcd1ed",
                "d75199d770465e0b",
                "d89408daa5c1ef4c",
                "e64ce9e6ab8192d4",
                "e845966ffc323b76",
                "f227f5f941090edc",
                "1123c65b53c7b853",
                "fc603157674ea711",
                "ff8a23c4144f6b47",
            }
        ),
    ),
    "crates/scp-crypto/src/lib.rs": (
        "RFC 8032 §7.1 TEST 1 and TEST 2 Ed25519 public keys and signatures",
        frozenset(
            {
                "324fa446f3610375",
                "4ebbe859de728e52",
                "5c8d7a1d8520a293",
                "9ee202a85da63321",
            }
        ),
    ),
    "crates/scp-ffi/uniffi/src/bridge.rs": (
        "a 16-byte saga nonce fixture",
        frozenset({"5947d7c33d783f94"}),
    ),
    "crates/scp-protocol/src/context/governance/tests/state.rs": (
        "economic_policy_hash and governance_state_hash of hand-written 05-contexts.md §5.12.3.5 and §5.13.3 forms, hashed by python3.12 hashlib",
        frozenset({"1802d0986b20229d", "76d27f5f7bf31140", "b082484eff8d331a"}),
    ),
    "crates/scp-protocol/src/context/pseudonym.rs": (
        "Vector 58's pseudonym preimages, which spec 25 states no script generates",
        frozenset({"4d61919cc6c61257", "66d11a29cd90b328"}),
    ),
    "crates/scp-protocol/src/trust/capability_definition.rs": (
        "the protocol-row digests of the 07-trust-validation-and-capabilities.md table",
        frozenset({"79c22d08d2b21756", "a0a19dc74ad3f614"}),
    ),
    "crates/scp-runtime-messaging/src/pseudonym_rotation_runtime_tests.rs": (
        "Vector 58's pseudonym preimages, which spec 25 states no script generates",
        frozenset({"4d61919cc6c61257", "66d11a29cd90b328"}),
    ),
}

SECTION_RE = re.compile(r"^--- (.*) ---$")
HEX_LINE_RE = re.compile(r"^(\S+) = 0x([0-9a-fA-F]+)$")
RUST_HEX_STRING_RE = re.compile(r'"((?:[0-9a-fA-F]|\\\n\s*)+)"')
# Whitespace is consumed in one place per piece: after `concat!(`, then after
# each piece and after its comma, which separates the two runs. No two adjacent
# iterations can split the same characters two ways, so a scan that fails, such
# as an unclosed `concat!(` over many pieces, stays linear.
RUST_CONCAT_RE = re.compile(
    r'concat!\(\s*((?:(?:"[0-9a-fA-F]*"|//[^\n]*\n)\s*(?:,\s*)?)+)\)'
)
RUST_CONCAT_PIECE_RE = re.compile(r'"([0-9a-fA-F]*)"')
RUST_CONTINUATION_RE = re.compile(r"\\\n\s*")
SPEC_HEX_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{16,})\s*$")
SPEC_HEX_TOKEN_RE = re.compile(r"(?<![0-9A-Za-z])([0-9a-fA-F]{32,})(?![0-9A-Za-z])")
SPEC_HEADING_RE = re.compile(r"^#{2,} ")
# A vector's section opens with a `### Vector N:` heading, or, for Vectors 1
# to 4 of §25.1, a bold `**Vector N:` line.
VECTOR_HEADING_RE = re.compile(r"^(?:#{2,} |\*\*)Vector (\d+)\b", re.MULTILINE)
# Vector headings whose bytes spec 25 says no script generates.
NOT_GENERATED = ("### Vector 58:",)
WHITESPACE_RE = re.compile(r"\s")
EMITTED_HEX_RE = re.compile(
    r"^(vector_(?:41|48)\.[\w.]+|push\.bridge_target) = 0x([0-9a-fA-F]+)$",
    re.MULTILINE,
)
# Every name the generator emits for a field of a Vector 48 entry, hex or text.
ENTRY_FIELD_RE = re.compile(r"^(vector_48\.entry_\d+\.(\S+)) = ", re.MULTILINE)
# The three strings `03-identity.md` §3.10.13 gives every entry.
ENTRY_FIELDS = frozenset({"id", "type", "serviceEndpoint"})
PUSH_BRIDGE_TARGET = "push.bridge_target"


def generator_output(directory: str | None) -> str:
    """Returns what the generator prints, kept in `directory` when one is given.

    The generator reads no other file and no clock, so its source decides its output. The
    kept file is named by the digest of that source, so an edit to the generator never
    meets the output of an older one.
    """
    if directory is None:
        return run_generator()
    source = hashlib.sha256(GENERATOR.read_bytes()).hexdigest()
    kept = pathlib.Path(directory, f"{source}.txt")
    if kept.is_file():
        return kept.read_text(encoding="utf-8")
    generated = run_generator()
    kept.parent.mkdir(parents=True, exist_ok=True)
    kept.write_text(generated, encoding="utf-8")
    return generated


def run_generator() -> str:
    """Returns the generator's standard output, or raises when it fails."""
    done = subprocess.run(
        [sys.executable, str(GENERATOR)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        raise SystemExit(f"{GENERATOR.name} exited {done.returncode}:\n{done.stderr}")
    return done.stdout


def spec_values(generated: str) -> list[tuple[str, str]]:
    """Returns (name, lowercase hex) for each hex value under a §25 section."""
    values = []
    in_spec_section = False
    for line in generated.splitlines():
        section = SECTION_RE.match(line)
        if section:
            in_spec_section = section.group(1).startswith("§25")
            continue
        value = HEX_LINE_RE.match(line)
        if in_spec_section and value:
            values.append((value.group(1), value.group(2).lower()))
    return values


def spec_hex_runs(spec: str) -> list[tuple[int, str]]:
    """Returns (line, hex run) for each long hex run spec 25 prints outside an exempt vector."""
    runs = []
    pending: list[str] = []
    pending_line = 0
    exempt = False
    for number, line in enumerate(spec.splitlines(), start=1):
        if SPEC_HEADING_RE.match(line):
            exempt = line.startswith(NOT_GENERATED)
        whole = SPEC_HEX_LINE_RE.match(line)
        if whole:
            if not pending:
                pending_line = number
            pending.append(whole.group(1))
            continue
        if pending:
            if not exempt:
                runs.append((pending_line, "".join(pending)))
            pending = []
        if not exempt:
            runs.extend((number, token) for token in SPEC_HEX_TOKEN_RE.findall(line))
    if pending and not exempt:
        runs.append((pending_line, "".join(pending)))
    return [(number, run) for number, run in runs if len(run) >= 32]


def problems(generated: str, spec: str, rust_tests: dict[str, str]) -> list[str]:
    """Returns one line per value that breaks either inclusion."""
    found = []
    values = spec_values(generated)
    if not values:
        found.append("the generator emitted no hex value under a §25 section")
    flat_spec = WHITESPACE_RE.sub("", spec).lower()
    for name, value in values:
        if value not in flat_spec:
            found.append(f"spec 25 does not print {name} = 0x{value}")
    flat_generated = WHITESPACE_RE.sub("", generated).lower()
    for heading in NOT_GENERATED:
        if not any(line.startswith(heading) for line in spec.splitlines()):
            found.append(f"spec 25 has no heading {heading!r}; remove its exemption")
    runs = spec_hex_runs(spec)
    if not runs:
        found.append("spec 25 prints no hex run of 32 or more characters")
    for number, run in runs:
        if run.lower() not in flat_generated:
            found.append(
                f"spec 25 line {number} prints {run[:48]}..., which the generator does not emit"
            )
    vector_files = rust_vector_files(rust_tests)
    literal_count = 0
    for path, source in sorted(vector_files.items()):
        source_name, declared = FOREIGN.get(path, ("", frozenset()))
        used = set()
        for line, literal in rust_hex_literals(source):
            literal_count += 1
            if literal in flat_generated:
                continue
            key = foreign_key(literal)
            if key in declared:
                used.add(key)
                continue
            found.append(
                f"{path}:{line} asserts {literal[:48]}..., which the generator does "
                f"not emit; if another source owns it, add {key} to "
                f"FOREIGN[{path!r}] with that source"
            )
        found.extend(
            f"FOREIGN[{path!r}] ({source_name}) lists {key}, which the file no longer holds"
            for key in sorted(declared - used)
        )
    found.extend(
        f"FOREIGN lists {path}, which is not a tracked Rust file citing spec 25"
        for path in sorted(FOREIGN.keys() - vector_files.keys())
    )
    if literal_count == 0:
        found.append(
            "the Rust vector files hold no hex literal of 32 or more characters"
        )
    printed = {value for _, value in values} | {run.lower() for _, run in runs}
    for path, source in sorted(rust_tests.items()):
        if path in vector_files:
            continue
        found.extend(
            f"{path}:{line} holds the spec 25 value {literal[:48]}... but cites no "
            "spec 25 section, so check 3 does not scan it"
            for line, literal in rust_hex_literals(source)
            if literal in printed and literal not in WELL_KNOWN
        )
    return found


@functools.lru_cache(maxsize=None)
def cites_spec_25(source: str) -> bool:
    return CITES_SPEC_25_RE.search(source) is not None


def vector_number_problems(spec: str) -> list[str]:
    """Refuses a vector number that heads more than one spec 25 section (check 8)."""
    numbers = VECTOR_HEADING_RE.findall(spec)
    if not numbers:
        return ["spec 25 has no `### Vector N` heading"]
    return [
        f"spec 25 has {numbers.count(n)} headings for Vector {n}; give each vector its own number"
        for n in sorted(set(numbers), key=int)
        if numbers.count(n) > 1
    ]


def rust_vector_files(rust_tests: dict[str, str]) -> dict[str, str]:
    """Returns the Rust files that cite spec 25, which check 3 scans."""
    return {
        path: source
        for path, source in rust_tests.items()
        if cites_spec_25(source)
    }


# Cached because the self-test reads every Rust file again for each planted case.
@functools.lru_cache(maxsize=None)
def rust_hex_literals(source: str) -> list[tuple[int, str]]:
    """Returns (line, lowercase hex) for each hex string literal of 32 or more
    characters, joining `\\`-continued lines and the pieces of one `concat!`."""
    found = [
        (match.start(), RUST_CONTINUATION_RE.sub("", match.group(1)))
        for match in RUST_HEX_STRING_RE.finditer(source)
    ]
    found += [
        (match.start(), "".join(RUST_CONCAT_PIECE_RE.findall(match.group(1))))
        for match in RUST_CONCAT_RE.finditer(source)
    ]
    return [
        (source.count("\n", 0, at) + 1, literal.lower())
        for at, literal in sorted(found)
        if len(literal) >= 32
    ]


def foreign_key(literal: str) -> str:
    return hashlib.sha256(literal.encode()).hexdigest()[:16]


def bridge_target_problems(generated: str) -> list[str]:
    """Recomputes Vector 70's bridge target from Vector 41's identifier, and
    refuses every Vector 48 entry field other than the three strings."""
    emitted = {name: value.lower() for name, value in EMITTED_HEX_RE.findall(generated)}
    identifier = emitted.get("vector_41.identifier")
    if identifier is None or len(identifier) != 64:
        return ["the generator emitted no 32-byte vector_41.identifier"]
    found = []
    if emitted.get("vector_48.identifier") != identifier:
        found.append("vector_48.identifier differs from vector_41.identifier")
    want = hashlib.sha256(b"scp:did:" + bytes.fromhex(identifier)).hexdigest()
    target = emitted.get(PUSH_BRIDGE_TARGET)
    if target is None:
        found.append(f"the generator emits no {PUSH_BRIDGE_TARGET}")
    elif target != want:
        found.append(
            f'{PUSH_BRIDGE_TARGET} = 0x{target}, but SHA-256("scp:did:" || '
            f"vector_41.identifier) = 0x{want}"
        )
    fields = [
        match.group(1)
        for match in ENTRY_FIELD_RE.finditer(generated)
        if match.group(2) not in ENTRY_FIELDS
    ]
    if not ENTRY_FIELD_RE.search(generated):
        found.append("the generator emits no vector_48 entry field")
    found.extend(
        f"{name}: a Vector 48 entry carries id, type and serviceEndpoint and nothing after them"
        for name in fields
    )
    return found


VECTOR_49_LABEL_RE = re.compile(r"^(vector_49\.[\w.]+) = ", re.MULTILINE)
# Fields of the withdrawn node-list layout, whose entries carried node
# bindings (`09-security-model.md` §9.6.3 defines entries as URLs only).
WITHDRAWN_NODE_LIST_FIELDS = (
    "binding",
    "possession",
    "operator_sig",
    "url_hash",
    "governor",
)


def node_list_problems(generated: str) -> list[str]:
    """Refuses every Vector 49 label that names a field of the withdrawn
    node-list layout, and a generator run that emits no Vector 49 label."""
    labels = VECTOR_49_LABEL_RE.findall(generated)
    if not labels:
        return ["the generator emits no vector_49 label"]
    return [
        f"{label}: a §9.6.3 node-list entry is a URL and carries no {field}"
        for label in labels
        for field in WITHDRAWN_NODE_LIST_FIELDS
        if field in label
    ]


# The labels that must stay pinned: the §9.5.2 preimages whose byte layout
# no other vector fixes.
REQUIRED_LABELS = tuple(
    f"{vector}.{field}"
    for vector in (
        "vector_148",
        "vector_149",
        "vector_149.absent",
        "vector_151",
        "vector_152",
    )
    for field in ("canonical_hash", "signature_field_sha256")
)


def required_label_problems(generated: str) -> list[str]:
    """Names every `REQUIRED_LABELS` entry the generator run does not emit."""
    emitted = {line.split(" = ", 1)[0] for line in generated.splitlines()}
    return [
        f"the generator emits no {label}"
        for label in REQUIRED_LABELS
        if label not in emitted
    ]


SIGNATURE_FIXTURE = ROOT / "tests" / "conformance" / "vectors" / "composite_signatures.json"


def signature_fixture_problems(generated: str, raw: bytes | None) -> list[str]:
    """Check 9: `raw`, the fixture file's bytes (None when it is missing),
    against the digest and count the generator emits."""
    import json

    emitted = dict(line.split(" = ", 1) for line in generated.splitlines() if " = " in line)
    want = emitted.get("composite_signatures.sha256")
    count = emitted.get("composite_signatures.count")
    if want is None or count is None:
        return ["the generator emits no composite_signatures.sha256 or .count"]
    if raw is None:
        return [f"{SIGNATURE_FIXTURE.relative_to(ROOT)} is missing; run the generator with --write-fixtures"]
    found = []
    if "0x" + hashlib.sha256(raw).hexdigest() != want:
        found.append(
            f"{SIGNATURE_FIXTURE.relative_to(ROOT)} is not the file the generator writes; "
            "run `python3.12 scripts/gen-test-vectors-p256.py --write-fixtures`"
        )
    fields = json.loads(raw)["signatures"]
    if len(fields) != int(count):
        found.append(f"composite signature fixture holds {len(fields)} entries, not {count}")
    for label, text in fields.items():
        field = bytes.fromhex(text)
        length = int.from_bytes(field[:2], "big")
        if len(field) != 4732 or length > 4730 or any(field[2 + length :]):
            found.append(f"composite signature fixture entry {label} is not a signature field")
    return found


def read_signature_fixture() -> bytes | None:
    return SIGNATURE_FIXTURE.read_bytes() if SIGNATURE_FIXTURE.is_file() else None


# Every `name = 0x...` line the generator emits.
ANY_EMITTED_HEX_RE = re.compile(r"^([\w.]+) = 0x([0-9a-fA-F]+)$", re.MULTILINE)
ABSENT_SENTINEL = hashlib.sha256(b"\x00").digest()
ABSENT_VAR = (32).to_bytes(4, "big") + ABSENT_SENTINEL


def absent_form_problems(generated: str) -> list[str]:
    """Recomputes the §9.5.1 absent forms check 7 names, independently of
    the generator."""
    emitted = {name: value.lower() for name, value in ANY_EMITTED_HEX_RE.findall(generated)}
    found = []
    for name, want in (
        ("vector_4.absent_sentinel", ABSENT_SENTINEL),
        ("vector_4.absent_var", ABSENT_VAR),
    ):
        got = emitted.get(name)
        if got is None:
            found.append(f"the generator emits no {name}")
        elif got != want.hex():
            found.append(f"{name} = 0x{got}, not the §9.5.1 form 0x{want.hex()}")
    v34 = emitted.get("vector_34.preimage")
    tail = ABSENT_VAR + (1_700_000_000).to_bytes(8, "big") + ABSENT_SENTINEL
    if v34 is None:
        found.append("the generator emits no vector_34.preimage")
    elif bytes.fromhex(v34).count(tail) != 1:
        found.append(
            "vector_34.preimage does not carry the prefixed absent evidence, "
            "issued_at 1700000000 and the bare absent expires_at once"
        )
    v151 = emitted.get("vector_151.preimage")
    v152 = emitted.get("vector_152.preimage")
    drop_event = emitted.get("vector_151.drop_event")
    if v151 is None or v152 is None or drop_event is None:
        found.append("the generator emits no vector_151 or vector_152 preimage")
    else:
        with_drop, without = bytes.fromhex(v151), bytes.fromhex(v152)
        if with_drop[:-32] != without[:-32]:
            found.append("vector_151 and vector_152 differ before their last 32 bytes")
        if with_drop[-32:].hex() != drop_event:
            found.append("vector_151.preimage does not end with vector_151.drop_event")
        if without[-32:] != ABSENT_SENTINEL:
            found.append("vector_152.preimage does not end with the bare absent sentinel")
    return found


def replace_emitted(generated: str, name: str, value: bytes) -> str:
    """Replaces the value the generator emitted for `name` with `value`."""
    prefix = f"{name} = 0x"
    lines = generated.splitlines()
    hits = [i for i, line in enumerate(lines) if line.startswith(prefix)]
    assert len(hits) == 1, f"one generated line starts with {prefix}"
    lines[hits[0]] = prefix + value.hex()
    return "\n".join(lines)


def plant_node_binding(generated: str) -> str:
    """Adds a withdrawn-layout node binding to Vector 49's first entry, after
    `vector_49.url_0`."""
    marker = "vector_49.url_0 = "
    binding = hashlib.sha256(b"\x00").hexdigest()
    lines = []
    for line in generated.splitlines():
        lines.append(line)
        if line.startswith(marker):
            lines.append(f"vector_49.entry_0.binding = 0x{binding}")
    return "\n".join(lines)


def load_rust_tests() -> dict[str, str]:
    """Returns every tracked Rust file by repository path. A tracked file the
    working tree has deleted is not read: the commit that stages the deletion
    leaves it untracked."""
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.rs"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout.decode()
    return {
        path: (ROOT / path).read_text(encoding="utf-8", errors="replace")
        for path in listed.split("\0")
        if path and (ROOT / path).is_file()
    }


def flip_hex_digit(text: str, at: int) -> str:
    """Returns `text` with the hex digit at `at` replaced by a different digit."""
    return text[:at] + ("0" if text[at] not in "0" else "1") + text[at + 1 :]


def plant_in_spec_line(spec: str, number: int, from_end: bool) -> str:
    """Changes one hex digit of the hex run that starts on spec line `number`."""
    lines = spec.split("\n")
    line = lines[number - 1]
    run = SPEC_HEX_TOKEN_RE.search(line) or SPEC_HEX_LINE_RE.match(line)
    assert run is not None, f"spec line {number} holds no hex run"
    group = 1
    at = run.end(group) - 1 if from_end else run.start(group)
    lines[number - 1] = flip_hex_digit(line, at)
    return "\n".join(lines)


def plant_import_time_bridge_target(generated: str) -> str:
    """Replaces Vector 70's bridge target with SHA-256("scp:did:"), the value
    the generator emitted while it hashed INCEPTION_IDENTIFIER at import,
    before Vector 41 set it."""
    wrong = hashlib.sha256(b"scp:did:").hexdigest()
    lines = []
    for line in generated.splitlines():
        name, sep, _value = line.partition(" = 0x")
        if sep and name == PUSH_BRIDGE_TARGET:
            line = f"{name} = 0x{wrong}"
        lines.append(line)
    return "\n".join(lines)


def plant_relay_era_entry_field(generated: str) -> str:
    """Adds the relay-era `bridgeTarget` field to Vector 48's entry 0, after
    that entry's `serviceEndpoint`."""
    absent = hashlib.sha256(b"\x00").hexdigest()
    marker = "vector_48.entry_0.serviceEndpoint = "
    lines = []
    for line in generated.splitlines():
        lines.append(line)
        if line.startswith(marker):
            lines.append(f"vector_48.entry_0.bridgeTarget = 0x{absent}")
    return "\n".join(lines)


def without_lines(generated: str, prefix: str) -> str:
    """Drops every generated line that starts with `prefix`, so a guard that
    requires the line has nothing to read."""
    kept = [line for line in generated.splitlines() if not line.startswith(prefix)]
    assert len(kept) < len(generated.splitlines()), (
        f"no generated line starts with {prefix}"
    )
    return "\n".join(kept)


def self_test(generated: str) -> int:
    """Plants one changed digit per case and requires a report that names the plant."""
    spec = SPEC.read_text(encoding="utf-8")
    rust_tests = load_rust_tests()
    if (
        problems(generated, spec, rust_tests)
        or bridge_target_problems(generated)
        or node_list_problems(generated)
        or required_label_problems(generated)
        or absent_form_problems(generated)
        or vector_number_problems(spec)
        or signature_fixture_problems(generated, read_signature_fixture())
    ):
        print("self-test: the unmodified tree must pass first", file=sys.stderr)
        return 1
    runs = spec_hex_runs(spec)
    first_line, _ = runs[0]
    last_line, _ = runs[-1]
    path = "crates/scp-runtime/tests/test_vectors.rs"
    source = rust_tests[path]
    _, literal = rust_hex_literals(source)[0]
    planted_literal = flip_hex_digit(literal, 0)
    # A file no list names: it cites spec 25 and asserts a drifted value.
    new_path = "crates/scp-new/tests/new_vectors.rs"
    new_file = f'// spec 25 Vector 1\nconst V: &str = "{planted_literal}";\n'
    # The last `concat!` piece of Vector 153's `M'` is shorter than 32
    # characters, so only the joined literal can catch a change to it.
    kc_path = "crates/scp-crypto/src/composite.rs"
    kc_source = rust_tests[kc_path]
    kc_piece = '"d481c7e586c39ac1ed",'
    assert kc_source.count(kc_piece) == 1, "Vector 153's last concat! piece moved"
    uncited = f'const V: &str = "{literal}";\n'
    # An unclosed `concat!(` over many empty pieces: a regex whose pieces can
    # share whitespace two ways backtracks exponentially on it.
    started = time.monotonic()
    rust_hex_literals("concat!(" + ' ""' * 5000)
    unclosed_concat_seconds = time.monotonic() - started
    # Two values spec 25 prints that the generator does not emit, each of a
    # kind check 2 lets through: Vector 58's preimage sits under a
    # NOT_GENERATED heading, and Vector 27's pseudonym_key is `0x`-prefixed,
    # which SPEC_HEX_TOKEN_RE skips. A Rust literal of either fails unless
    # FOREIGN declares it in its file.
    flat_generated = WHITESPACE_RE.sub("", generated).lower()
    flat_spec = WHITESPACE_RE.sub("", spec).lower()
    pseudonym_path = "crates/scp-protocol/src/context/pseudonym.rs"
    not_generated = [
        value
        for _, value in rust_hex_literals(rust_tests[pseudonym_path])
        if value not in flat_generated
    ]
    assert not_generated and all(v in flat_spec for v in not_generated), (
        "pseudonym.rs no longer holds a Vector 58 value spec 25 prints"
    )
    vector_27_key = "746573742d70736575646f6e796d2d6b6579"
    assert f"0x{vector_27_key}" in spec and vector_27_key not in flat_generated, (
        "Vector 27's pseudonym_key moved or is now generated"
    )
    cases = {
        "a second spec 25 heading for Vector 1": (
            vector_number_problems(spec + "\n### Vector 1: a planted second section\n"),
            "headings for Vector 1;",
        ),
        f"the first digit of the spec 25 run at line {first_line}": (
            problems(
                generated, plant_in_spec_line(spec, first_line, False), rust_tests
            ),
            f"line {first_line} ",
        ),
        f"the last digit of the spec 25 run at line {last_line}": (
            problems(generated, plant_in_spec_line(spec, last_line, True), rust_tests),
            f"line {last_line} ",
        ),
        "a changed digit in a Rust vector test literal": (
            problems(
                generated,
                spec,
                {**rust_tests, path: source.replace(literal, planted_literal, 1)},
            ),
            planted_literal[:48],
        ),
        "a drifted literal in a new file that cites spec 25": (
            problems(generated, spec, {**rust_tests, new_path: new_file}),
            f"{new_path}:2 ",
        ),
        "a changed digit in the last concat! piece of Vector 153's M'": (
            problems(
                generated,
                spec,
                {
                    **rust_tests,
                    kc_path: kc_source.replace(kc_piece, '"d481c7e586c39ac1ee",'),
                },
            ),
            f"{kc_path}:",
        ),
        "an undeclared Vector 58 value in a file that cites spec 25": (
            problems(
                generated,
                spec,
                {
                    **rust_tests,
                    new_path: f'// spec 25 Vector 58\nconst V: &str = "{not_generated[0]}";\n',
                },
            ),
            f"{new_path}:2 ",
        ),
        "an undeclared 0x-prefixed spec 25 value in a file that cites spec 25": (
            problems(
                generated,
                spec,
                {
                    **rust_tests,
                    new_path: f'// spec 25 Vector 27\nconst V: &str = "{vector_27_key}";\n',
                },
            ),
            f"{new_path}:2 ",
        ),
        "a spec 25 value in a file that cites no spec 25 section": (
            problems(generated, spec, {**rust_tests, new_path: uncited}),
            "cites no spec 25 section",
        ),
        "an unclosed concat! of 5,000 pieces scanned in under one second": (
            [f"scanned in {unclosed_concat_seconds:.3f}s"]
            if unclosed_concat_seconds < 1.0
            else [],
            "scanned in ",
        ),
        "an empty generator run": (
            problems("", spec, rust_tests),
            "no hex value under a §25 section",
        ),
        "a Vector 70 bridge target hashed over an empty identifier": (
            bridge_target_problems(plant_import_time_bridge_target(generated)),
            f"{PUSH_BRIDGE_TARGET} = 0x",
        ),
        "a relay-era bridgeTarget field on a Vector 48 entry": (
            bridge_target_problems(plant_relay_era_entry_field(generated)),
            "vector_48.entry_0.bridgeTarget",
        ),
        "a generator run that emits no Vector 70 bridge target": (
            bridge_target_problems(without_lines(generated, PUSH_BRIDGE_TARGET)),
            f"emits no {PUSH_BRIDGE_TARGET}",
        ),
        "a generator run that emits no Vector 48 entry field": (
            bridge_target_problems(without_lines(generated, "vector_48.entry_")),
            "emits no vector_48 entry field",
        ),
        "a withdrawn-layout node binding on a Vector 49 entry": (
            node_list_problems(plant_node_binding(generated)),
            "vector_49.entry_0.binding",
        ),
        "a generator run that emits no Vector 49 label": (
            node_list_problems(without_lines(generated, "vector_49.")),
            "emits no vector_49 label",
        ),
        "a generator run that emits no Vector 148 signature": (
            required_label_problems(without_lines(generated, "vector_148.signature")),
            "emits no vector_148.signature",
        ),
        "a generator run that emits no absent-form Vector 149 hash": (
            required_label_problems(
                without_lines(generated, "vector_149.absent.canonical_hash")
            ),
            "emits no vector_149.absent.canonical_hash",
        ),
        "a generator run that emits no Vector 152 signature": (
            required_label_problems(without_lines(generated, "vector_152.signature")),
            "emits no vector_152.signature",
        ),
        "a Vector 4 prefixed absent form without its length prefix": (
            absent_form_problems(
                replace_emitted(generated, "vector_4.absent_var", ABSENT_SENTINEL)
            ),
            "vector_4.absent_var = 0x",
        ),
        "a Vector 34 preimage whose absent evidence lost its prefix": (
            absent_form_problems(
                replace_emitted(
                    generated,
                    "vector_34.preimage",
                    bytes.fromhex(
                        dict(ANY_EMITTED_HEX_RE.findall(generated))["vector_34.preimage"]
                    ).replace(ABSENT_VAR, ABSENT_SENTINEL, 1),
                )
            ),
            "prefixed absent evidence",
        ),
        "a Vector 152 preimage whose absent drop_event is prefixed": (
            absent_form_problems(
                replace_emitted(
                    generated,
                    "vector_152.preimage",
                    bytes.fromhex(
                        dict(ANY_EMITTED_HEX_RE.findall(generated))["vector_152.preimage"]
                    )[:-32]
                    + ABSENT_VAR,
                )
            ),
            "vector_152",
        ),
    }
    # One hex digit inside the first signature, past its two-byte length, so
    # the planted file keeps the fixture's shape and only its digest differs.
    fixture = (read_signature_fixture() or b"").decode()
    first_value = fixture.index('": "', fixture.index('"signatures"')) + len('": "')
    planted_fixture = flip_hex_digit(fixture, first_value + 8).encode()
    assert planted_fixture != fixture.encode(), "the planted fixture is the fixture"
    cases["a composite signature fixture with one changed byte"] = (
        signature_fixture_problems(generated, planted_fixture),
        "composite_signatures.json",
    )
    missed = [
        name
        for name, (found, marker) in cases.items()
        if not any(marker in line for line in found)
    ]
    for name in missed:
        print(f"self-test: the check missed {name}", file=sys.stderr)
    if not missed:
        print(f"self-test: the check caught all {len(cases)} planted cases")
    return 1 if missed else 0


def main(argv: list[str]) -> int:
    if argv[1:] not in ([], ["--self-test"], ["--self-test", "--scan"]):
        print(__doc__, file=sys.stderr)
        return 2
    generated = generator_output(os.environ.get("TEST_VECTORS_DIR"))
    if argv[1:]:
        status = self_test(generated)
        if status or argv[-1] == "--self-test":
            return status
    found = problems(generated, SPEC.read_text(encoding="utf-8"), load_rust_tests())
    found += bridge_target_problems(generated)
    found += node_list_problems(generated)
    found += required_label_problems(generated)
    found += absent_form_problems(generated)
    found += vector_number_problems(SPEC.read_text(encoding="utf-8"))
    found += signature_fixture_problems(generated, read_signature_fixture())
    for line in found:
        print(line, file=sys.stderr)
    if found:
        print(
            f"{len(found)} test-vector mismatches; regenerate with "
            "`python3.12 scripts/gen-test-vectors-p256.py`",
            file=sys.stderr,
        )
        return 1
    print(
        f"test vectors match: {len(spec_values(generated))} generated values in spec 25"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
