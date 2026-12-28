#!/usr/bin/env python3.12
"""Writes the fuzz seeds cut from the spec 25 test vectors.

`scripts/gen-test-vectors-p256.py` prints a whole record as its length and
its SHA-256, so this script runs the generator with its `sha256` and
`join_key_seal` wrapped and keeps every input it hashed and every plaintext
it sealed. Each seed below is one of those values, found by the digest the
generator printed for it, with the target's selector byte in front where
the target dispatches on one. A refusal seed is a vector with one named
change; `fuzz/refusal-seeds.txt` lists it.

Run it from the repository root, then `fuzz/examples/seed_emit.rs`, which
builds the seeds no vector prints from the vector parts this script writes
to `fuzz/target/seed-parts/`:

    python3.12 fuzz/vector_seeds.py
    (cd fuzz && cargo run --locked --example seed_emit)

`fuzz/examples/seed_check.rs` checks every seed against its target.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORPUS = ROOT / "fuzz" / "corpus"
# Vector values `fuzz/examples/seed_emit.rs` builds seeds from; under the
# fuzz crate's ignored `target/`, so no part is committed.
PARTS = ROOT / "fuzz" / "target" / "seed-parts"
GENERATOR = ROOT / "scripts" / "gen-test-vectors-p256.py"
GOVERNANCE_STATE_TESTS = (
    ROOT / "crates/scp-protocol/src/context/governance/tests/state.rs"
)

# `05-contexts.md` §5.16.5: a host assignment and a record signature.
HOST_ASSIGNMENT_LEN = 4868
RECORD_SIG_LEN = 4828
# A chain entry's header: genesis_hash, position, item_hash, previous_hash.
CHAIN_ENTRY_HEADER_LEN = 32 + 8 + 32 + 32
# `b"SCP-CONTEXT-ITEM-V1:" ‖ 0x11`, before a context record in its item_hash.
CONTEXT_ITEM_PREFIX_LEN = 21
# `b"SCP-CONTEXT-EVIDENCE-V1:"`, before an evidence core in its evidence_hash.
EVIDENCE_TAG_LEN = 24
# `SCP_SIGNATURE_BYTES`, `09-security-model.md` §9.5 "The signature field".
SCP_SIGNATURE_BYTES = 4732
# `MAX_OPERATORS`, `crates/scp-protocol/src/context/genesis.rs`.
MAX_OPERATORS = 8


def be32(value: int) -> bytes:
    return struct.pack(">I", value)


class Vectors:
    """The generator's printed values and the bytes behind its digests."""

    def __init__(self) -> None:
        spec = importlib.util.spec_from_file_location("gen_test_vectors", GENERATOR)
        if spec is None or spec.loader is None:
            raise SystemExit(f"cannot load {GENERATOR}")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        hashed: dict[bytes, bytes] = {}
        sealed: dict[bytes, bytes] = {}
        real_sha256, real_seal = gen.sha256, gen.join_key_seal

        def sha256(*parts: bytes) -> bytes:
            digest = real_sha256(*parts)
            hashed.setdefault(digest, b"".join(parts))
            return digest

        def join_key_seal(*args: bytes) -> bytes:
            out = real_seal(*args)
            sealed[out] = args[-1]
            return out

        gen.sha256, gen.join_key_seal = sha256, join_key_seal
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            if gen.main() != 0:
                raise SystemExit("the generator failed")
        self.values: dict[str, str] = {}
        for line in printed.getvalue().splitlines():
            match = re.match(r"^(\S+) = (.*)$", line)
            if match:
                self.values[match.group(1)] = match.group(2)
        self.hashed = hashed
        self.sealed = sealed

    def number(self, label: str) -> int:
        return int(self.values[label])

    def hashed_by(self, label: str) -> bytes:
        """The input whose SHA-256 the generator printed as `label`."""
        digest = bytes.fromhex(self.values[label].removeprefix("0x"))
        if digest not in self.hashed:
            raise SystemExit(f"{label}: no hashed input has this digest")
        return self.hashed[digest]

    def record(self, label: str, length: str | None = None) -> bytes:
        """`hashed_by(label)`, checked against the length `length` printed."""
        raw = self.hashed_by(label)
        if length is not None and len(raw) != self.number(length):
            raise SystemExit(f"{label}: {len(raw)} bytes, {length} says {self.number(length)}")
        return raw

    def opened(self, label: str) -> bytes:
        """The plaintext of the sealed blob whose SHA-256 is `label`."""
        return self.sealed[self.hashed_by(label)]


def assignments(field: bytes) -> list[bytes]:
    """The assignments of a `BE32(n) ‖ n × assignment` list."""
    (count,) = struct.unpack(">I", field[:4])
    body = field[4:]
    if len(body) != count * HOST_ASSIGNMENT_LEN:
        raise SystemExit("an assignment list whose length is not its count's")
    return [body[i * HOST_ASSIGNMENT_LEN : (i + 1) * HOST_ASSIGNMENT_LEN] for i in range(count)]


def signature_count_at(record: bytes, count: int) -> int:
    """The offset of the `BE32(n)` that precedes the `n` record signatures
    ending `record`."""
    at = len(record) - 4 - count * RECORD_SIG_LEN
    if record[at : at + 4] != be32(count):
        raise SystemExit("the record does not end in its record signatures")
    return at


def genesis_has_predecessor_at(record: bytes) -> int:
    """The offset of `has_predecessor` in a genesis record
    (`05-contexts.md` §5.16.6)."""
    (count,) = struct.unpack(">I", record[4:8])
    at = 8 + 32 * count + 32  # operator_set
    at += 32  # params_hash
    for _ in range(count):
        at += 32  # key_state_head
        at += 1 + record[at]  # role
    return at + 32 + 32  # creator, pair_digest


def rust_concat(source: str, name: str) -> bytes:
    """The bytes of `const NAME: &str = concat!(r#"…"#, …);` in `source`."""
    match = re.search(rf"const {name}: &str = concat!\((.*?)\);", source, re.S)
    if match is None:
        raise SystemExit(f"no const {name}")
    return "".join(re.findall(r'r#"(.*?)"#', match.group(1), re.S)).encode()


def parts(v: Vectors) -> dict[str, bytes]:
    """The vector values `seed_emit.rs` reads, by file name."""
    leaf = v.record("vector_124.leaf_hash")
    if leaf[:1] != b"\x00":
        raise SystemExit("Vector 124's leaf hash is not RFC 6962's leaf form")
    item_112 = v.record("vector_112.item_hash")[CONTEXT_ITEM_PREFIX_LEN:]
    if len(item_112) != v.number("vector_112.item_len"):
        raise SystemExit("Vector 112's item_hash input is not its item")
    return {
        "genesis_101": v.record("vector_101.genesis_record_sha256", "vector_101.genesis_record_len"),
        "address_record_118_direct": v.record("vector_118.direct.record_sha256"),
        "baseline_frame_122": v.record("vector_122.baseline_frame_sha256"),
        "join_key_grant_119": v.record(
            "vector_119.join_key_seal_sha256", "vector_119.join_key_seal_len"
        ),
        "leaf_124": leaf[1:],
        "entry_112": v.record("vector_112.entry_sha256", "vector_112.entry_len"),
        "item_112": item_112,
    }


def seeds(v: Vectors) -> dict[str, dict[str, bytes]]:
    attestation = v.record("vector_140.attestation_sha256", "vector_140.attestation_len")
    bad_signature_length = bytearray(attestation)
    bad_signature_length[168:170] = b"\xff\xff"  # the signature field's length, past 4,730

    genesis = v.record("vector_101.genesis_record_sha256", "vector_101.genesis_record_len")
    predecessor_2 = bytearray(genesis)
    predecessor_2[genesis_has_predecessor_at(genesis)] = 2

    frame = v.record("vector_49.frame_sha256", "vector_49.frame_len")
    count_zero = bytearray(frame[: 1 + 32 + 8])  # version, genesis_hash, threshold, n
    count_zero[37:41] = be32(0)

    entry_1 = v.record("vector_109.chain_entry_1_sha256")
    base_assignments = assignments(
        v.record("vector_122.baseline_field_host_assignments_sha256")
    )
    member_head = bytes.fromhex(v.values["vector_111.assignment_member_head"].removeprefix("0x"))
    admin_head = bytes.fromhex(v.values["vector_111.assignment_admin_head"].removeprefix("0x"))
    by_head = {}
    for assignment in base_assignments:
        for name, head in (("member", member_head), ("admin", admin_head)):
            if assignment.startswith(head):
                by_head[name] = assignment
    if set(by_head) != {"member", "admin"}:
        raise SystemExit("Vector 122's assignments are not Vector 111's two")

    receipt = v.record("vector_117.message_receipt.body_sha256")
    direct = v.record("vector_118.direct.record_sha256")
    swapped = bytearray(direct)
    at = 32 + 8 + 2 + 4  # genesis_hash, sequence, suite, BE32(n)
    if direct[at - 4 : at] != be32(2):
        raise SystemExit("Vector 118's direct record does not carry two assignments")
    first = direct[at : at + HOST_ASSIGNMENT_LEN]
    second = direct[at + HOST_ASSIGNMENT_LEN : at + 2 * HOST_ASSIGNMENT_LEN]
    swapped[at : at + 2 * HOST_ASSIGNMENT_LEN] = second + first

    divergence = v.opened("vector_121.divergence_sealed_sha256")
    if divergence[:1] != b"\x00":
        raise SystemExit("Vector 121's divergence post is not a single blob")

    # Vector 123's re-attestation is `position ‖ entry_digest ‖ BE32(n) ‖ n ×
    # (operator ‖ key_state_head ‖ signature)`; one operator's
    # `reattest_post` is `position ‖ entry_digest` and its entry.
    reattestation = v.record(
        "vector_123.head_reattestation_sha256", "vector_123.head_reattestation_len"
    )
    reattest_entry_len = 32 + 32 + SCP_SIGNATURE_BYTES
    if reattestation[40:44] != be32(2):
        raise SystemExit("Vector 123's re-attestation does not list two operators")
    reattest_post = reattestation[:40] + reattestation[44 : 44 + reattest_entry_len]

    governance_state = GOVERNANCE_STATE_TESTS.read_text()

    return {
        "fuzz_misconduct_attestation": {
            "seed_vector_140": attestation,
            "refuse_vector_140_one_byte_short": attestation[:-1],
            "refuse_vector_140_signature_length": bytes(bad_signature_length),
        },
        "fuzz_genesis_record": {
            "seed_vector_101": genesis,
            "seed_has_predecessor_2": bytes(predecessor_2),
        },
        "fuzz_node_list_record": {
            "vector_49": frame,
            "operator_count_zero": bytes(count_zero),
            "signature_count_nine": frame[: signature_count_at(frame, 2)]
            + be32(MAX_OPERATORS + 1),
        },
        "fuzz_context_chain": {
            "seed_vector_109_entry_a": entry_1,
            "seed_vector_109_entry_b": v.record("vector_109.chain_entry_2_sha256"),
            "seed_vector_109_record_sig": entry_1[
                CHAIN_ENTRY_HEADER_LEN + 4 : CHAIN_ENTRY_HEADER_LEN + 4 + RECORD_SIG_LEN
            ],
            "seed_vector_111_assignment_member": by_head["member"],
            "seed_vector_111_assignment_admin": by_head["admin"],
            "seed_vector_113_start_entry": v.record("vector_113.start_se_sha256"),
        },
        "fuzz_context_answers": {
            "seed_vector_117_message_receipt": b"\x00" + receipt,
            "seed_vector_117_resubmission_receipt": b"\x00"
            + v.record("vector_117.resubmission_receipt.body_sha256"),
            "seed_vector_117_refusal_11": b"\x01"
            + v.record("vector_117.message_refusal_11.body_sha256"),
            "seed_vector_117_refusal_8": b"\x01"
            + v.record("vector_117.message_refusal_8.body_sha256"),
            "seed_vector_117_resubmission_refusal": b"\x01"
            + v.record("vector_117.resubmission_refusal.body_sha256"),
            "seed_vector_118_direct": b"\x02" + direct,
            "seed_vector_118_bridged": b"\x02" + v.record("vector_118.bridged.record_sha256"),
            "probe_address_assignments_swapped": b"\x02" + bytes(swapped),
            # position, submission_hash, then a signature count one past the bound.
            "probe_receipt_signature_count_9": b"\x00" + receipt[:40] + be32(MAX_OPERATORS + 1),
            "probe_truncated_receipt": b"\x00" + receipt[:29],
        },
        "fuzz_context_records": {
            "seed_start_vector_122": b"\x00" + v.record("vector_122.start_item_sha256"),
            "seed_host_change_vector_122": b"\x00"
            + v.record("vector_122.host_change_item_sha256"),
            "seed_move_vector_122": b"\x00"
            + v.record("vector_122.move_item_hash")[CONTEXT_ITEM_PREFIX_LEN:],
            "seed_baseline_record_vector_122": b"\x00"
            + v.record("vector_122.baseline_item_hash")[CONTEXT_ITEM_PREFIX_LEN:],
            "seed_baseline_frame_vector_122": b"\x01"
            + v.record("vector_122.baseline_frame_sha256"),
        },
        "fuzz_head_route_records": {
            "seed_head_record_vector_121": b"\x00"
            + v.record("vector_121.head_record_sha256", "vector_121.head_record_len"),
            "seed_divergence_post_vector_121": b"\x01" + divergence[1:],
            "seed_founding_confirmation_vector_103": b"\x02"
            + v.record("vector_103.founding_confirmation_sha256"),
            "seed_close_notice_vector_112": b"\x03"
            + v.record("vector_112.notice_sha256", "vector_112.notice_len"),
            "seed_reattest_post_vector_123": b"\x04" + reattest_post,
            "seed_head_sealed_vector_121": b"\x05" + v.record("vector_121.head_sealed_sha256"),
            "seed_divergence_sealed_vector_121": b"\x05"
            + v.record("vector_121.divergence_sealed_sha256"),
        },
        "fuzz_context_evidence": {
            "seed_equivocation": v.record("vector_109.evidence_sha256", "vector_109.evidence_len"),
            "seed_drop": v.record("vector_123.drop_evidence_sha256"),
            "seed_founding_misconduct": v.record("vector_113.evidence_hash")[EVIDENCE_TAG_LEN:],
            "seed_founding_no_misconduct": v.record("vector_113.honest_hash")[EVIDENCE_TAG_LEN:],
        },
        "fuzz_context_submission": {
            "seed_subscriber_envelope": v.record(
                "vector_116.envelope_sha256", "vector_116.envelope_len"
            ),
        },
        "fuzz_record_carrier": {
            "seed_first_blob_evidence": v.record(
                "vector_120.first_blob_sha256", "vector_120.first_blob_len"
            ),
        },
        "fuzz_governance_state_value": {
            "vector_111": v.record("vector_122.baseline_field_governance_state_sha256"),
            "criterion_3_fixture": rust_concat(governance_state, "FIXTURE_STATE"),
        },
    }


def main() -> int:
    vectors = Vectors()
    PARTS.mkdir(parents=True, exist_ok=True)
    for name, raw in parts(vectors).items():
        (PARTS / name).write_bytes(raw)
    for target, named in seeds(vectors).items():
        directory = CORPUS / target
        if not directory.is_dir():
            raise SystemExit(f"{directory} is no corpus directory")
        for name, raw in named.items():
            (directory / name).write_bytes(raw)
            print(f"{target}/{name} {len(raw)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
