#!/usr/bin/env python3.12
"""Writes `tests/conformance/vectors/outlet_catalog_hash.json`, the catalog and
schema hash fixture of `.docs/specs/25-test-vectors.md` §25.24.5.

The MessagePack encoder below follows the rules of `.docs/specs/05-contexts.md`
§5.4.1, "The MessagePack form of each hashed term", and shares no code with
the Rust core whose bridges the fixture tests. Each number case is checked
against the bytes §5.4.1 lists before the file is written.

Usage: python3.12 scripts/gen-outlet-catalog-hash-fixture.py
"""

import hashlib
import json
import struct
from pathlib import Path

OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "tests/conformance/vectors/outlet_catalog_hash.json"
)

I64_MIN, U64_MAX = -(2**63), 2**64 - 1


def parse(text):
    # §5.4.1: an integer literal is the integer it denotes; any other literal,
    # and an integer literal outside -2^63..2^64-1, is the nearest double.
    def parse_int(s):
        v = int(s)
        return v if I64_MIN <= v <= U64_MAX else float(v)

    return json.loads(text, parse_int=parse_int, parse_float=float)


def enc_int(v):
    if 0 <= v <= 0x7F:
        return bytes([v])
    if -32 <= v < 0:
        return struct.pack(">b", v)
    if v > 0:
        for lim, tag, fmt in (
            (0xFF, 0xCC, ">B"),
            (0xFFFF, 0xCD, ">H"),
            (0xFFFFFFFF, 0xCE, ">I"),
        ):
            if v <= lim:
                return bytes([tag]) + struct.pack(fmt, v)
        return b"\xcf" + struct.pack(">Q", v)
    for lim, tag, fmt in (
        (-128, 0xD0, ">b"),
        (-32768, 0xD1, ">h"),
        (-(2**31), 0xD2, ">i"),
    ):
        if v >= lim:
            return bytes([tag]) + struct.pack(fmt, v)
    return b"\xd3" + struct.pack(">q", v)


def enc_str(s):
    b = s.encode()
    n = len(b)
    if n <= 31:
        return bytes([0xA0 | n]) + b
    if n <= 0xFF:
        return b"\xd9" + bytes([n]) + b
    if n <= 0xFFFF:
        return b"\xda" + struct.pack(">H", n) + b
    return b"\xdb" + struct.pack(">I", n) + b


def enc_len(n, fix, t16, t32):
    if n <= 15:
        return bytes([fix | n])
    if n <= 0xFFFF:
        return bytes([t16]) + struct.pack(">H", n)
    return bytes([t32]) + struct.pack(">I", n)


def enc(v):
    if v is None:
        return b"\xc0"
    if v is True:
        return b"\xc3"
    if v is False:
        return b"\xc2"
    if isinstance(v, int):
        return enc_int(v)
    if isinstance(v, float):
        if v.is_integer() and I64_MIN <= v <= U64_MAX:
            return enc_int(int(v))
        return b"\xcb" + struct.pack(">d", v)
    if isinstance(v, str):
        return enc_str(v)
    if isinstance(v, list):
        return enc_len(len(v), 0x90, 0xDC, 0xDD) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(v.items(), key=lambda kv: kv[0].encode())
        return enc_len(len(items), 0x80, 0xDE, 0xDF) + b"".join(
            enc_str(k) + enc(x) for k, x in items
        )
    raise TypeError(type(v))


def catalog_mp(entries):
    # Each MessageTemplate is [key, template], in the caller's order.
    return enc_len(len(entries), 0x90, 0xDC, 0xDD) + b"".join(
        b"\x92" + enc_str(e["key"]) + enc_str(e["template"]) for e in entries
    )


def schema_mp(input_text, output_text, aggregate_text):
    # OutletSchema is [input, output, aggregate], an absent aggregate nil.
    return (
        b"\x93"
        + enc(parse(input_text))
        + enc(parse(output_text))
        + (b"\xc0" if aggregate_text is None else enc(parse(aggregate_text)))
    )


def schema_case(name, input_text, output_text, aggregate_text):
    mp = schema_mp(input_text, output_text, aggregate_text)
    return mp, {
        "name": name,
        "term": "schema",
        "input_schema": input_text,
        "output_schema": output_text,
        "aggregate_schema": aggregate_text,
        "messagepack": mp.hex(),
        "hash": hashlib.sha256(mp).hexdigest(),
    }


LONG = (
    "This template runs past 255 bytes so that its MessagePack string takes the str 16 form; "
    * 4
)[:300]
assert len(LONG.encode()) == 300
LABEL = "a forty-byte label for the schema case.."
assert len(LABEL.encode()) == 40

catalogs = [
    ("catalog-empty", "[]"),
    ("catalog-one-entry", '[{"key":"greeting","template":"Hello, {name}."}]'),
    (
        "catalog-two-entries-str16",
        json.dumps(
            [
                {"key": "receipt.issued", "template": "Your receipt is ready."},
                {"key": "receipt.detail", "template": LONG},
            ],
            separators=(",", ":"),
        ),
    ),
]
schema_texts = (
    '{"type":"object","properties":{"zeta":{"type":"string","maxLength":40},'
    '"alpha":{"type":"integer","minimum":-9223372036854775808,"maximum":18446744073709551615}},'
    '"required":["zeta","alpha"],"additionalProperties":false,"x-indexed":true,'
    '"x-nullable":null,"x-scale":0.5,"x-label":"' + LABEL + '"}',
    '{"type":"object","properties":{"ok":{"type":"boolean"},"count":{"type":"integer","minimum":-1}}}',
    '{"type":"object","properties":{"total":{"type":"integer","maximum":300}}}',
)
OUTPUT_TEXT = '{"type":"object"}'
numbers = [
    ("number-1", "1"),
    ("number-1.0", "1.0"),
    ("number-1e2", "1e2"),
    ("number-minus-0", "-0"),
    ("number-0.5", "0.5"),
    ("number-2^64-1", "18446744073709551615"),
    ("number-minus-2^63", "-9223372036854775808"),
    ("number-2^64", "18446744073709551616"),
    ("number-9007199254740993.5", "9007199254740993.5"),
]
# The bytes §5.4.1 lists for each number literal.
SPEC_NUMBER_BYTES = {
    "1": "01",
    "1.0": "01",
    "1e2": "64",
    "-0": "00",
    "0.5": "cb3fe0000000000000",
    "18446744073709551615": "cfffffffffffffffff",
    "-9223372036854775808": "d38000000000000000",
    "18446744073709551616": "cb43f0000000000000",
    "9007199254740993.5": "cf0020000000000002",
}

cases = []
for name, text in catalogs:
    mp = catalog_mp(json.loads(text))
    cases.append(
        {
            "name": name,
            "term": "catalog",
            "catalog": text,
            "messagepack": mp.hex(),
            "hash": hashlib.sha256(mp).hexdigest(),
        }
    )
cases.append(schema_case("schema-nontrivial", *schema_texts)[1])
# Each literal sits under the keyword "x" of an input schema that the
# registration checks accept: an object type, and two properties on one side.
STRING_PROP = "81" + "a474797065" + "a6737472696e67"  # {"type":"string"}
OBJECT_TYPE = "a474797065" + "a66f626a656374"  # "type": "object"
for name, lit in numbers:
    text = (
        '{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}},"x":'
        + lit
        + "}"
    )
    mp, case = schema_case(name, text, OUTPUT_TEXT, None)
    # input map: "properties" < "type" < "x" by UTF-8 bytes.
    input_hex = (
        "83"
        + "aa70726f70657274696573"
        + "82"
        + "a161"
        + STRING_PROP
        + "a162"
        + STRING_PROP
        + OBJECT_TYPE
        + "a178"
        + SPEC_NUMBER_BYTES[lit]
    )
    expected = "93" + input_hex + "81" + OBJECT_TYPE + "c0"
    assert mp.hex() == expected, (lit, mp.hex(), expected)
    cases.append(case)

assert catalog_mp(json.loads(catalogs[2][1])).hex().count("da012c") == 1
out = {
    "spec_section": ".docs/specs/05-contexts.md §5.4.1; .docs/specs/25-test-vectors.md §25.24.5",
    "story": "SCP-OUT-040",
    "cases": cases,
}
OUTPUT.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
print(len(cases), "cases written to", OUTPUT)
