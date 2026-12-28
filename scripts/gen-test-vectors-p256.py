#!/usr/bin/env python3.12
"""Regenerates every keyed value printed in `.docs/specs/25-test-vectors.md`.

`.docs/specs/09-security-model.md` §9.5 mandates ECDSA on NIST P-256 with
SHA-256 for every SCP signature, from 2026-09-10. This script is the authority for
every byte §25 prints that depends on a key or a signature. It implements
P-256 field and point arithmetic, RFC 6979 deterministic ECDSA with SHA-256,
low-`s` normalization, SEC1 point encoding, HKDF-SHA256, HMAC-SHA256, the
§9.5.1 canonical hash construction, the RFC 6962 Merkle construction, the
MessagePack subset the SCP structures serializes into, and AES-128-GCM with
the RFC 8291 WebPush message encryption and the RFC 9180 HPKE base-mode seal
built on it.

The script depends on nothing outside the Python standard library, with one
exception: Vector 141's Argon2id key (`17-persistence-and-storage.md` §17.8,
64 MiB) comes from the `cryptography` package, because a pure-Python
Argon2id took 45 seconds for that one derivation (measured 2026-12-25) and CI
runs this script on every pull request. Without the package the script exits
with an error that names it and prints no vector. Every
public key it derives is computed twice, by two independent scalar
multiplications (a Jacobian ladder and an affine double-and-add), and a third
time through the `cryptography` package when that package imports. A mismatch
raises before anything is printed.

Run it from the repository root:

    python3.12 scripts/gen-test-vectors-p256.py

The output is deterministic: the same tree prints the same bytes on every run.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import sys
import unicodedata

# ---------------------------------------------------------------------------
# NIST P-256 (secp256r1) domain parameters — FIPS 186-5 / SEC2 §2.4.2
# ---------------------------------------------------------------------------

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
HALF_N = N // 2

Point = tuple[int, int] | None


# ---------------------------------------------------------------------------
# Implementation A — Jacobian coordinates, MSB-first double-and-add
# ---------------------------------------------------------------------------


def _jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x, y, z = pt
    if y == 0 or z == 0:
        return (0, 0, 0)
    delta = (z * z) % P
    gamma = (y * y) % P
    beta = (x * gamma) % P
    alpha = (3 * (x - delta) * (x + delta)) % P
    x3 = (alpha * alpha - 8 * beta) % P
    z3 = ((y + z) * (y + z) - gamma - delta) % P
    y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % P
    return (x3, y3, z3)


def _jac_add(
    p1: tuple[int, int, int], p2: tuple[int, int, int]
) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1 = (z1 * z1) % P
    z2z2 = (z2 * z2) % P
    u1 = (x1 * z2z2) % P
    u2 = (x2 * z1z1) % P
    s1 = (y1 * z2 * z2z2) % P
    s2 = (y2 * z1 * z1z1) % P
    if u1 == u2:
        if s1 != s2:
            return (0, 0, 0)
        return _jac_double(p1)
    h = (u2 - u1) % P
    i = (2 * h) % P
    i = (i * i) % P
    j = (h * i) % P
    r = (2 * (s2 - s1)) % P
    v = (u1 * i) % P
    x3 = (r * r - j - 2 * v) % P
    y3 = (r * (v - x3) - 2 * s1 * j) % P
    z3 = (((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h) % P
    return (x3, y3, z3)


def _jac_to_affine(pt: tuple[int, int, int]) -> Point:
    x, y, z = pt
    if z == 0:
        return None
    zinv = pow(z, -1, P)
    zinv2 = (zinv * zinv) % P
    return ((x * zinv2) % P, (y * zinv2 * zinv) % P)


def scalar_mult_jacobian(k: int, point: Point) -> Point:
    """Scalar multiplication in Jacobian coordinates (implementation A)."""
    if point is None or k % N == 0:
        return None
    acc = (0, 0, 0)
    cur = (point[0], point[1], 1)
    for bit in bin(k)[2:]:
        acc = _jac_double(acc)
        if bit == "1":
            acc = _jac_add(acc, cur)
    return _jac_to_affine(acc)


# ---------------------------------------------------------------------------
# Implementation B — affine coordinates, LSB-first double-and-add
#
# B shares no line of arithmetic with A. Every public key below is computed by
# both, and the two results are compared before the key is used.
# ---------------------------------------------------------------------------


def _affine_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult_affine(k: int, point: Point) -> Point:
    """Scalar multiplication in affine coordinates (implementation B)."""
    if point is None or k % N == 0:
        return None
    result: Point = None
    addend = point
    k = k % N
    while k:
        if k & 1:
            result = _affine_add(result, addend)
        addend = _affine_add(addend, addend)
        k >>= 1
    return result


G: Point = (GX, GY)


def on_curve(point: Point) -> bool:
    if point is None:
        return True
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


# ---------------------------------------------------------------------------
# SEC1 point encoding (§9.5: 33-byte compressed for signature-verification
# keys, 65-byte uncompressed for MLS and DHKEM(P-256) keys)
# ---------------------------------------------------------------------------


def encode_compressed(point: Point) -> bytes:
    assert point is not None, "the point at infinity has no SEC1 encoding"
    x, y = point
    return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")


def encode_uncompressed(point: Point) -> bytes:
    assert point is not None, "the point at infinity has no SEC1 encoding"
    x, y = point
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def decode_point(encoded: bytes) -> Point:
    if encoded[0] == 0x04:
        assert len(encoded) == 65
        return (
            int.from_bytes(encoded[1:33], "big"),
            int.from_bytes(encoded[33:65], "big"),
        )
    assert len(encoded) == 33 and encoded[0] in (0x02, 0x03)
    x = int.from_bytes(encoded[1:], "big")
    alpha = (x * x * x + A * x + B) % P
    y = pow(alpha, (P + 1) // 4, P)
    if y % 2 != encoded[0] & 1:
        y = P - y
    return (x, y)


# ---------------------------------------------------------------------------
# Hashes and key-derivation functions
# ---------------------------------------------------------------------------


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac_sha256(prk, block + info + bytes([counter]))
        out += block
        counter += 1
    return out[:length]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def seed_to_scalar(seed: bytes, label: bytes) -> int:
    """FIPS 186-5 Appendix A.2.1, the extra-random-bits method.

    §9.10.4 of the security-model spec states this rule in full: expand the
    seed to 48 bytes with HKDF-Expand-SHA256 under `label`, read those bytes
    as a big-endian integer, reduce modulo `n - 1`, and add one. The result
    lies in `[1, n - 1]`.
    """
    expanded = hkdf_expand(seed, label, 48)
    return (int.from_bytes(expanded, "big") % (N - 1)) + 1


# ---------------------------------------------------------------------------
# Keypairs, with the independent cross-checks C2 requires
# ---------------------------------------------------------------------------

try:  # pragma: no cover - the check is stronger when the package is present
    from cryptography.hazmat.primitives.asymmetric import ec as _ec

    _HAVE_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover
    _ec = None
    _HAVE_CRYPTOGRAPHY = False


class KeyPair:
    """A P-256 keypair whose public point three implementations agree on."""

    def __init__(self, scalar: int, name: str) -> None:
        assert 1 <= scalar <= N - 1, f"{name}: scalar outside [1, n-1]"
        self.name = name
        self.d = scalar
        point_a = scalar_mult_jacobian(scalar, G)
        point_b = scalar_mult_affine(scalar, G)
        assert point_a == point_b, f"{name}: the two scalar multiplications disagree"
        assert on_curve(point_a), f"{name}: derived point is not on P-256"
        if _HAVE_CRYPTOGRAPHY:
            reference = (
                _ec.derive_private_key(scalar, _ec.SECP256R1())
                .public_key()
                .public_numbers()
            )
            assert point_a == (reference.x, reference.y), (
                f"{name}: the cryptography package computed a different public key"
            )
        self.point = point_a

    @property
    def compressed(self) -> bytes:
        return encode_compressed(self.point)

    @property
    def uncompressed(self) -> bytes:
        return encode_uncompressed(self.point)

    @property
    def private_bytes(self) -> bytes:
        return self.d.to_bytes(32, "big")


def keypair_from_seed(seed: bytes, label: bytes, name: str) -> KeyPair:
    return KeyPair(seed_to_scalar(seed, label), name)


# ---------------------------------------------------------------------------
# RFC 6979 deterministic ECDSA over a prehashed 32-byte digest
# ---------------------------------------------------------------------------


def _bits2int(data: bytes) -> int:
    value = int.from_bytes(data, "big")
    excess = len(data) * 8 - N.bit_length()
    return value >> excess if excess > 0 else value


def _int2octets(value: int) -> bytes:
    return value.to_bytes(32, "big")


def _bits2octets(data: bytes) -> bytes:
    z1 = _bits2int(data)
    z2 = z1 - N
    return _int2octets(z2 if z2 >= 0 else z1)


class Rfc6979Nonces:
    """RFC 6979 §3.2 with HMAC-SHA256, over an already-computed digest.

    RFC 6979 §3.2 step h continues the HMAC-DRBG from where the previous
    candidate left off, so a signer that rejects a candidate draws the NEXT
    one rather than re-running the derivation and drawing the same one again.
    This is an iterator for that reason: re-calling a plain function would not
    terminate on the r == 0 or s == 0 branches of `ecdsa_sign`.
    """

    def __init__(self, d: int, digest: bytes) -> None:
        v = b"\x01" * 32
        k = b"\x00" * 32
        m = _int2octets(d) + _bits2octets(digest)
        k = hmac_sha256(k, v + b"\x00" + m)
        v = hmac_sha256(k, v)
        k = hmac_sha256(k, v + b"\x01" + m)
        self._k = k
        self._v = hmac_sha256(k, v)

    def __next__(self) -> int:
        while True:
            self._v = hmac_sha256(self._k, self._v)
            candidate = _bits2int(self._v)
            if 1 <= candidate <= N - 1:
                return candidate
            self._k = hmac_sha256(self._k, self._v + b"\x00")
            self._v = hmac_sha256(self._k, self._v)


def rfc6979_nonce(d: int, digest: bytes) -> int:
    """The first RFC 6979 candidate, which is the one every vector here uses."""
    return next(Rfc6979Nonces(d, digest))


def ecdsa_sign(d: int, digest: bytes, *, low_s: bool = True) -> bytes:
    """Signs a 32-byte digest, returning the 64-byte raw `r || s` form (§9.5)."""
    e = _bits2int(digest)
    nonces = Rfc6979Nonces(d, digest)
    while True:
        k = next(nonces)
        point = scalar_mult_jacobian(k, G)
        assert point is not None
        r = point[0] % N
        if r == 0:
            continue
        s = (pow(k, -1, N) * (e + r * d)) % N
        if s == 0:
            continue
        if low_s and s > HALF_N:
            s = N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verify(public: Point, digest: bytes, signature: bytes) -> bool:
    """Verifies a 64-byte raw signature, rejecting high-`s` per §9.5."""
    if len(signature) != 64 or public is None:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (1 <= r <= N - 1 and 1 <= s <= N - 1):
        return False
    if s > HALF_N:
        return False
    e = _bits2int(digest)
    w = pow(s, -1, N)
    u1 = (e * w) % N
    u2 = (r * w) % N
    point = _affine_add(scalar_mult_jacobian(u1, G), scalar_mult_jacobian(u2, public))
    if point is None:
        return False
    return point[0] % N == r


# ---------------------------------------------------------------------------
# §9.5.1 canonical hash construction
# ---------------------------------------------------------------------------

ABSENT_SENTINEL = sha256(b"\x00")


def var_field(value: bytes | str) -> bytes:
    raw = value.encode() if isinstance(value, str) else value
    return len(raw).to_bytes(4, "big") + raw


def fixed_field(value: bytes) -> bytes:
    return value


def u64(value: int) -> bytes:
    return value.to_bytes(8, "big")


def u32(value: int) -> bytes:
    return value.to_bytes(4, "big")


def u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def u8(value: int) -> bytes:
    return bytes([value])


def absent_var() -> bytes:
    """An absent optional whose present form carries a length prefix."""
    return u32(32) + ABSENT_SENTINEL


def absent_fixed() -> bytes:
    """An absent optional whose present form is fixed-length."""
    return ABSENT_SENTINEL


def canonical_preimage(domain: str, *fields: bytes) -> bytes:
    return domain.encode() + b"".join(fields)


def scp_text_form(identifier: bytes) -> str:
    """§25.29 Vector 57: `scp:` plus lowercase unpadded base32, 56 characters."""
    return "scp:" + base64.b32encode(identifier).decode().rstrip("=").lower()


def fixture_identifier(role: str) -> str:
    """A fixture party's identifier in text form, following the §25.9
    precedent: the identifier is SHA-256 of a stated ASCII label, one label
    per role, so no fixture claims a binding to a key it does not hold."""
    return scp_text_form(sha256(f"SCP test vector identifier {role}".encode()))


ID_SENDER = fixture_identifier("sender")
ID_VOTER = fixture_identifier("voter")
ID_SYNC_MEMBER = fixture_identifier("sync member")
ID_EVENT_LOG_ACTOR = fixture_identifier("event-log actor")
ID_APP = fixture_identifier("app")
ID_AGENT = fixture_identifier("agent")
ID_TTL_MEMBER_A = fixture_identifier("a")
ID_TTL_MEMBER_B = fixture_identifier("b")
ID_CONSEQUENCE_MEMBER = fixture_identifier("m")
ID_CAROL = fixture_identifier("carol")
ID_DAVE = fixture_identifier("dave")
ID_ALICE = fixture_identifier("alice")
ID_BOB = fixture_identifier("bob")
ID_PROPOSER = fixture_identifier("proposer")
ID_NEW_MEMBER = fixture_identifier("new member")
ID_HPKE_SENDER = fixture_identifier("hpke sender")
ID_HPKE_MEMBER = fixture_identifier("hpke member")
ID_ISSUER = fixture_identifier("issuer")
ID_SUBJECT = fixture_identifier("subject")
ID_VERIFIER = fixture_identifier("verifier")
ID_DEFINER = fixture_identifier("definer")
ID_PSEUDONYMIZED_MEMBER = fixture_identifier("pseudonymized member")
ID_ANNOUNCING_MEMBER = fixture_identifier("announcing member")
ID_OTHER_MEMBER = fixture_identifier("other member")
ID_LEAF_ATTESTER = fixture_identifier("leaf attester")


# ---------------------------------------------------------------------------
# RFC 6962 Merkle construction (§9.5)
# ---------------------------------------------------------------------------


def leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00", data)


def interior_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01", left, right)


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return sha256(b"")
    if len(leaves) == 1:
        return leaves[0]
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    return interior_hash(merkle_root(leaves[:split]), merkle_root(leaves[split:]))


# ---------------------------------------------------------------------------
# Envelope padding (§9.10.3)
# ---------------------------------------------------------------------------

BUCKETS = [256, 1024, 4096, 16384, 65536, 262144]


def pad(payload: bytes) -> bytes:
    needed = len(payload) + 4
    for bucket in BUCKETS:
        if needed <= bucket:
            return payload + b"\x00" * (bucket - needed) + u32(len(payload))
    raise ValueError("PayloadTooLarge")


# ---------------------------------------------------------------------------
# MessagePack subset
#
# Three SCP structures reach MessagePack: the identity-link attestation's
# sub-structures (`rmp_serde::to_vec_named`, a name-keyed map), the event-log
# `Event` and its payloads (`rmp_serde::to_vec`, positional arrays), and the
# `DataProvenance` record (positional). rmp-serde writes a Rust unit enum
# variant as the variant's name, a fixed-size byte array as an array of
# integers, and a `serde_bytes` field as a MessagePack binary.
# ---------------------------------------------------------------------------


def mp_str(value: str) -> bytes:
    raw = value.encode()
    if len(raw) < 32:
        return bytes([0xA0 | len(raw)]) + raw
    if len(raw) < 256:
        return b"\xd9" + bytes([len(raw)]) + raw
    return b"\xda" + len(raw).to_bytes(2, "big") + raw


def mp_bin(raw: bytes) -> bytes:
    if len(raw) < 256:
        return b"\xc4" + bytes([len(raw)]) + raw
    return b"\xc5" + len(raw).to_bytes(2, "big") + raw


def mp_uint(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    if value < 0x100:
        return b"\xcc" + bytes([value])
    if value < 0x10000:
        return b"\xcd" + value.to_bytes(2, "big")
    if value < 0x100000000:
        return b"\xce" + value.to_bytes(4, "big")
    return b"\xcf" + value.to_bytes(8, "big")


def mp_array(items: list[bytes]) -> bytes:
    if len(items) < 16:
        head = bytes([0x90 | len(items)])
    else:
        head = b"\xdc" + len(items).to_bytes(2, "big")
    return head + b"".join(items)


def mp_map(pairs: list[tuple[str, bytes]]) -> bytes:
    if len(pairs) < 16:
        head = bytes([0x80 | len(pairs)])
    else:
        head = b"\xde" + len(pairs).to_bytes(2, "big")
    return head + b"".join(mp_str(key) + value for key, value in pairs)


def mp_byte_array(raw: bytes) -> bytes:
    """A Rust `[u8; N]` without `serde_bytes`: an array of N integers."""
    return mp_array([mp_uint(byte) for byte in raw])


def mp_none() -> bytes:
    return b"\xc0"


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------


def hexs(raw: bytes) -> str:
    return binascii.hexlify(raw).decode()


_LINES: list[str] = []


def emit(label: str, value: object) -> None:
    _LINES.append(f"{label} = {value}")


def emit_hex(label: str, raw: bytes) -> None:
    emit(label, "0x" + hexs(raw))


def section(title: str) -> None:
    _LINES.append("")
    _LINES.append(f"--- {title} ---")


# ---------------------------------------------------------------------------
# Self-tests. Every one of these runs before a single vector is emitted.
# ---------------------------------------------------------------------------


def self_test() -> None:
    # SHA-256 sanity (§25.17 step 1).
    assert (
        hexs(sha256(b""))
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )

    # RFC 6979 §A.2.5 — P-256, SHA-256, message "sample". The published
    # nonce, r, and s pin the deterministic-nonce construction end to end.
    d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    pair = KeyPair(d, "RFC 6979 A.2.5")
    assert (
        f"{pair.point[0]:064x}"
        == "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    ), "RFC 6979 A.2.5 public key mismatch"
    digest = sha256(b"sample")
    assert (
        f"{rfc6979_nonce(d, digest):064x}"
        == "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60"
    ), "RFC 6979 A.2.5 nonce mismatch"
    raw = ecdsa_sign(d, digest, low_s=False)
    assert hexs(raw[:32]) == (
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    ), "RFC 6979 A.2.5 r mismatch"
    assert hexs(raw[32:]) == (
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    ), "RFC 6979 A.2.5 s mismatch"

    # The A.2.5 signature carries a high `s`, so §9.5's low-`s` rule rejects
    # it and accepts the normalized form of the same signature.
    assert not ecdsa_verify(pair.point, digest, raw), "high-`s` must be rejected"
    normalized = ecdsa_sign(d, digest, low_s=True)
    assert ecdsa_verify(pair.point, digest, normalized), "low-`s` must verify"

    # Point encoding round-trips.
    assert decode_point(encode_compressed(pair.point)) == pair.point
    assert decode_point(encode_uncompressed(pair.point)) == pair.point

    # HKDF-SHA256 — RFC 5869 §A.1 test case 1.
    okm = hkdf(
        ikm=bytes([0x0B] * 22),
        salt=bytes(range(0x0D)),
        info=bytes(range(0xF0, 0xFA)),
        length=42,
    )
    assert hexs(okm) == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    ), "RFC 5869 A.1 mismatch"

    # The MessagePack subset, against the §25.8 Vector 35 `DataProvenance`
    # hash. The scp-protocol KAT `vector_35_data_provenance_hash_kat` derives
    # the same value independently through `rmp_serde`, so this pins the
    # encoder here to the encoder production uses.
    assert hexs(sha256(data_provenance_bytes())) == (
        "fa9cbfad74121473e2df010ac3b39f74bc30912d9168bc2efc77a25077ad1c01"
    ), "DataProvenance MessagePack mismatch"

    # AES-128, GCM and RFC 8291 message encryption (§25.30).
    webpush_self_test()

    # GF(2^8) and BIP39 for the headless backups (§25.40).
    check_gf256()
    check_bip39_against_trezor()
    check_argon2id_rfc9106()


# ---------------------------------------------------------------------------
# §25.2 Reference key material
# ---------------------------------------------------------------------------

# The two 32-byte seeds SCP's test vectors have carried since before the curve
# change of §9.5. They are retained so the corpus's provenance stays legible,
# and they are inputs to the seed-to-scalar rule below and nothing more.
REF_SEED_1 = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
REF_SEED_2 = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
)
REF_SEED_3 = bytes.fromhex(
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
)

# The HKDF-Expand label §25.2 defines for its own fixtures. It names no
# protocol object, so §9.18.2 registers no separator for it.
TEST_VECTOR_KEY_LABEL = b"SCP-TEST-VECTOR-KEY-V1"

REF_KEY_1 = keypair_from_seed(REF_SEED_1, TEST_VECTOR_KEY_LABEL, "reference key")
REF_KEY_2 = keypair_from_seed(REF_SEED_2, TEST_VECTOR_KEY_LABEL, "secondary key")
REF_KEY_3 = keypair_from_seed(REF_SEED_3, TEST_VECTOR_KEY_LABEL, "tertiary key")


def emit_reference_keys() -> None:
    section("§25.2 Reference key material")
    emit_hex("seed_1", REF_SEED_1)
    emit_hex("scalar_1", REF_KEY_1.private_bytes)
    emit_hex("public_1_compressed", REF_KEY_1.compressed)
    emit_hex("public_1_uncompressed", REF_KEY_1.uncompressed)
    emit_hex("seed_2", REF_SEED_2)
    emit_hex("scalar_2", REF_KEY_2.private_bytes)
    emit_hex("public_2_compressed", REF_KEY_2.compressed)
    emit_hex("public_2_uncompressed", REF_KEY_2.uncompressed)
    emit_hex("seed_3", REF_SEED_3)
    emit_hex("scalar_3", REF_KEY_3.private_bytes)
    emit_hex("public_3_compressed", REF_KEY_3.compressed)
    emit_hex("public_3_uncompressed", REF_KEY_3.uncompressed)


def sign_and_emit(label: str, preimage: bytes, key: KeyPair = REF_KEY_1) -> bytes:
    """Emits a preimage, its canonical hash, and the RFC 6979 signature."""
    digest = sha256(preimage)
    signature = ecdsa_sign(key.d, digest)
    assert ecdsa_verify(key.point, digest, signature), f"{label}: signature rejected"
    if _HAVE_CRYPTOGRAPHY:
        _verify_with_cryptography(key, digest, signature, label)
    emit(f"{label}.preimage_len", len(preimage))
    emit_hex(f"{label}.preimage", preimage)
    emit_hex(f"{label}.canonical_hash", digest)
    emit_hex(f"{label}.signature", signature)
    return digest


def _verify_with_cryptography(
    key: KeyPair, digest: bytes, signature: bytes, label: str
) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import utils as _utils

    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    public = _ec.EllipticCurvePublicNumbers(
        key.point[0], key.point[1], _ec.SECP256R1()
    ).public_key()
    try:
        public.verify(
            _utils.encode_dss_signature(r, s),
            digest,
            _ec.ECDSA(_utils.Prehashed(_HASH_SHA256)),
        )
    except InvalidSignature as exc:  # pragma: no cover
        raise AssertionError(f"{label}: cryptography rejected the signature") from exc


if _HAVE_CRYPTOGRAPHY:
    from cryptography.hazmat.primitives import hashes as _hashes

    _HASH_SHA256 = _hashes.SHA256()


# ---------------------------------------------------------------------------
# §25.3 Canonical hash construction vectors 1-4
# ---------------------------------------------------------------------------


def emit_canonical_encoding() -> None:
    section("§25.3 Canonical hash construction")
    emit_hex("vector_1.domain_separator", b"SCP-INNER-ENVELOPE-V1:")
    emit_hex("vector_2.var_field", var_field("#active"))
    emit_hex("vector_3.u64", u64(1_700_000_000))
    emit_hex("vector_4.absent_sentinel", ABSENT_SENTINEL)
    emit_hex("vector_4.absent_var", absent_var())


# ---------------------------------------------------------------------------
# §25.4 InnerEnvelope, §25.5 vote, §25.6 reset request
# ---------------------------------------------------------------------------

PAYLOAD_HASH = sha256(b"hello world")
PROVENANCE_HASH = bytes.fromhex(
    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
)


def inner_envelope_preimage(provenance: bytes | None) -> bytes:
    return canonical_preimage(
        "SCP-INNER-ENVELOPE-V1:",
        u16(256),
        u8(0x00),
        var_field("test-context-01"),
        var_field(ID_SENDER),
        u64(1),
        u64(0),
        u64(0),
        u64(1_700_000_000),
        var_field(PAYLOAD_HASH),
        var_field(provenance) if provenance is not None else absent_var(),
        var_field("#active"),
    )


VOTE_PROPOSAL_ID = bytes.fromhex(
    "0102030405060708091011121314151617181920212223242526272829303132"
)
RESET_NONCE = bytes.fromhex("01020304050607080910111213141516")


def emit_signing_vectors() -> None:
    section("§25.4 InnerEnvelope")
    emit_hex("vector_5.payload_hash", PAYLOAD_HASH)
    emit_hex("vector_6.provenance_hash", PROVENANCE_HASH)
    sign_and_emit("vector_5", inner_envelope_preimage(None))
    sign_and_emit("vector_6", inner_envelope_preimage(PROVENANCE_HASH))

    section("§25.5 Vote")
    emit_hex("vector_7.proposal_id", VOTE_PROPOSAL_ID)
    emit_hex("vector_8.nonce", RESET_NONCE)
    sign_and_emit(
        "vector_7",
        canonical_preimage(
            "SCP-VOTE-V1:",
            fixed_field(VOTE_PROPOSAL_ID),
            var_field(ID_VOTER),
            var_field('"Approve"'),
            u64(1_700_000_000),
        ),
    )

    section("§25.6 Reset request")
    sign_and_emit(
        "vector_8",
        canonical_preimage(
            "SCP-RESET-REQUEST-V2:",
            var_field("sync-test-context"),
            var_field(ID_SYNC_MEMBER),
            u64(42),
            u64(3),  # reset_counter
            u64(7),  # member_since
            fixed_field(sha256(b"SCP test vector reset key package")),
            fixed_field(sha256(b"SCP test vector reset replaced leaf key")),
            var_field("extended offline (8 days)"),
            fixed_field(RESET_NONCE),
            u64(1_700_000_000),
        ),
    )


# ---------------------------------------------------------------------------
# §25.7 Envelope padding
# ---------------------------------------------------------------------------


def emit_padding() -> None:
    section("§25.7 Envelope padding")
    cases = [
        ("vector_9", b""),
        ("vector_10", b"hello"),
        ("vector_11", b"\xab" * 252),
        ("vector_12", b"\xab" * 253),
        ("vector_13", b"\x42" * 262_140),
    ]
    for label, payload in cases:
        padded = pad(payload)
        emit(f"{label}.total_len", len(padded))
        emit_hex(f"{label}.trailing_length_field", padded[-4:])
    try:
        pad(b"\x00" * 262_141)
    except ValueError as exc:
        emit("vector_14.error", exc.args[0])
    else:  # pragma: no cover
        raise AssertionError("vector 14 must fail with PayloadTooLarge")


# ---------------------------------------------------------------------------
# §25.8 Merkle vectors
# ---------------------------------------------------------------------------


def emit_merkle() -> None:
    section("§25.8 Merkle tree")
    emit_hex("vector_15.empty_root", merkle_root([]))
    emit_hex("vector_16.root", merkle_root([leaf_hash(b"Hello")]))

    two = [leaf_hash(b"Event1"), leaf_hash(b"Event2")]
    emit_hex("vector_17.leaf_1", two[0])
    emit_hex("vector_17.leaf_2", two[1])
    emit_hex("vector_17.root", merkle_root(two))

    abc = [leaf_hash(b"A"), leaf_hash(b"B"), leaf_hash(b"C")]
    emit_hex("vector_18.leaf_1", abc[0])
    emit_hex("vector_18.leaf_2", abc[1])
    emit_hex("vector_18.leaf_3", abc[2])
    emit_hex("vector_18.interior_1", interior_hash(abc[0], abc[1]))
    emit_hex("vector_18.root", merkle_root(abc))

    abcd = abc + [leaf_hash(b"D")]
    emit_hex("vector_19.leaf_4", abcd[3])
    emit_hex("vector_19.interior_L", interior_hash(abcd[0], abcd[1]))
    emit_hex("vector_19.interior_R", interior_hash(abcd[2], abcd[3]))
    emit_hex("vector_19.root", merkle_root(abcd))

    emit_compact_range()


# ---------------------------------------------------------------------------
# §25.8 Vector 89 — compact range of a pruned prefix (§17.3)
#
# The compact range of leaves 0..p-1 holds one subtree per set bit of p,
# largest first. Its right fold equals the RFC 6962 root of the first p
# leaves; appending a leaf pushes a one-leaf subtree and merges the last two
# while they cover equal leaf counts.
# ---------------------------------------------------------------------------


def compact_range(leaves: list[bytes]) -> list[tuple[int, int, bytes]]:
    nodes: list[tuple[int, int, bytes]] = []
    start = 0
    for bit in reversed(range(len(leaves).bit_length())):
        size = 1 << bit
        if len(leaves) & size:
            nodes.append((start, size, merkle_root(leaves[start : start + size])))
            start += size
    return nodes


def compact_fold(nodes: list[tuple[int, int, bytes]]) -> bytes:
    root = nodes[-1][2]
    for node in reversed(nodes[:-1]):
        root = interior_hash(node[2], root)
    return root


def compact_append(
    nodes: list[tuple[int, int, bytes]], leaf: bytes, index: int
) -> list[tuple[int, int, bytes]]:
    out = list(nodes) + [(index, 1, leaf)]
    while len(out) >= 2 and out[-1][1] == out[-2][1]:
        right = out.pop()
        left = out.pop()
        out.append((left[0], left[1] * 2, interior_hash(left[2], right[2])))
    return out


def emit_compact_range() -> None:
    leaves = [leaf_hash(bytes([c])) for c in b"ABCDEFGHI"]
    for i in range(4, 9):
        emit_hex(f"vector_89.leaf_{i + 1}", leaves[i])
    for p in (1, 2, 3, 7, 8):
        nodes = compact_range(leaves[:p])
        assert len(nodes) == p.bit_count()
        fold = compact_fold(nodes)
        assert fold == merkle_root(leaves[:p]), f"fold != root at p={p}"
        after = compact_append(nodes, leaves[p], p)
        root_next = compact_fold(after)
        assert root_next == merkle_root(leaves[: p + 1]), f"append != root at p={p}"
        for start, size, digest in nodes:
            emit_hex(f"vector_89.p{p}.compact_range[{start},{start + size})", digest)
        emit_hex(f"vector_89.p{p}.last_leaf_hash", leaves[p - 1])
        emit_hex(f"vector_89.p{p}.root_{p}", fold)
        for start, size, digest in after:
            emit_hex(f"vector_89.p{p}.after_append[{start},{start + size})", digest)
        emit_hex(f"vector_89.p{p}.root_{p + 1}", root_next)


# ---------------------------------------------------------------------------
# §25.8 Vector 32/33 — typed event-log leaves
#
# Each leaf is SHA-256(0x00 || rmp_serde(Event)). `Event` serializes
# positionally: the `EventType` variant name, the actor DID string, the
# timestamp, the sequence, the `EventPayload` struct (one `serde_bytes`
# field), the 32-byte `prev_hash` as an array of integers, and the signature
# as a MessagePack binary.
# ---------------------------------------------------------------------------

KAT_CONTEXT_ID = "ctx-kat"
KAT_ACTOR_DID = ID_EVENT_LOG_ACTOR


def event_canonical_hash(
    tag: int, actor_did: str, timestamp: int, sequence: int, payload: bytes, prev: bytes
) -> bytes:
    return sha256(
        b"SCP-EVENT-V1:",
        u16(tag),
        var_field(actor_did),
        u64(timestamp),
        u64(sequence),
        var_field(payload),
        fixed_field(prev),
    )


def event_bytes(
    variant: str,
    actor_did: str,
    timestamp: int,
    sequence: int,
    payload: bytes,
    prev: bytes,
    signature: bytes,
) -> bytes:
    return mp_array(
        [
            mp_str(variant),
            mp_str(actor_did),
            mp_uint(timestamp),
            mp_uint(sequence),
            mp_array([mp_bin(payload)]),
            mp_byte_array(prev),
            mp_bin(signature),
        ]
    )


KAT_EVENTS = [
    (
        "AppBound",
        74,
        1_700_000_000,
        mp_array(
            [
                mp_str(ID_APP),
                mp_str("Scheduler"),
                mp_str("1.0.0"),
                mp_array([mp_str("outlet:call:*")]),
            ]
        ),
    ),
    (
        "SpendApproved",
        65,
        1_700_000_001,
        mp_array([mp_str(ID_AGENT), mp_uint(5000), mp_str("inference")]),
    ),
    (
        "TtlExtended",
        62,
        1_700_000_002,
        mp_array(
            [
                mp_uint(1_700_000_000),
                mp_uint(1_800_000_000),
                mp_byte_array(b"\xab" * 32),
                mp_array([mp_str(ID_TTL_MEMBER_A), mp_str(ID_TTL_MEMBER_B)]),
            ]
        ),
    ),
    (
        "RecoveryEpochAdvanced",
        73,
        1_700_000_003,
        mp_array([mp_uint(7), mp_uint(8)]),
    ),
    (
        "ContextTombstoned",
        60,
        1_700_000_004,
        mp_array([mp_str("ctx-dest"), mp_byte_array(b"\xcd" * 32)]),
    ),
    (
        "ConsequenceTriggered",
        67,
        1_700_000_005,
        (
            f"member_did={ID_CONSEQUENCE_MEMBER};rule_index=2;"
            "trigger_kind=absence;action_type=suspend"
        ).encode(),
    ),
    (
        "CommitBroadcastSucceeded",
        71,
        1_700_000_006,
        b"operation=join;attempts=3",
    ),
    (
        "RoleAssigned",
        6,
        1_700_000_007,
        mp_array([mp_str(ID_CAROL), mp_str("admin")]),
    ),
    (
        "MemberJoined",
        4,
        1_700_000_008,
        mp_array([mp_str(ID_DAVE), mp_str("member")]),
    ),
]


def emit_typed_leaves() -> None:
    section("§25.8 Vector 32/33 typed event-log leaves")
    prev = bytes(32)
    leaves: list[bytes] = []
    for sequence, (variant, tag, timestamp, payload) in enumerate(KAT_EVENTS):
        digest = event_canonical_hash(
            tag, KAT_ACTOR_DID, timestamp, sequence, payload, prev
        )
        signature = ecdsa_sign(REF_KEY_1.d, digest)
        assert ecdsa_verify(REF_KEY_1.point, digest, signature)
        leaf = leaf_hash(
            event_bytes(
                variant, KAT_ACTOR_DID, timestamp, sequence, payload, prev, signature
            )
        )
        emit_hex(f"vector_32.leaf_{sequence}_{variant}", leaf)
        leaves.append(leaf)
        prev = leaf
    root = merkle_root(leaves)
    emit_hex("vector_32.root", root)
    emit("vector_33.event_count", len(leaves))
    emit_hex("vector_33.checkpoint_merkle_root", root)


# ---------------------------------------------------------------------------
# §25.8 Vector 35 — DataProvenance provenance hash
# ---------------------------------------------------------------------------


def data_provenance_bytes() -> bytes:
    return mp_array(
        [
            mp_str("ctx-kat-provenance"),
            mp_str("Persistent"),
            mp_array([mp_str(ID_ALICE), mp_str(ID_BOB)]),
            mp_str("kat"),
            mp_map([("SharedContext", mp_str("ctx-shared"))]),
            mp_array([mp_uint(300), mp_uint(0)]),
            mp_str("Full"),
            mp_uint(1),
            mp_array([mp_str("ctx-hop-1")]),
            mp_uint(1000),
            mp_str("stripe"),
            mp_byte_array(b"\x11" * 32),
        ]
    )


def emit_provenance_hash() -> None:
    section("§25.8 Vector 35 provenance hash")
    emit_hex("vector_35.provenance_hash", sha256(data_provenance_bytes()))
    emit_hex("vector_35.absent_sentinel", ABSENT_SENTINEL)


# ---------------------------------------------------------------------------
# §25.9 Key-continuity fingerprint (§9.11)
# ---------------------------------------------------------------------------

IDENTIFIER_A = sha256(b"SCP test vector identifier A")
IDENTIFIER_B = sha256(b"SCP test vector identifier B")

ROOT_A_1 = keypair_from_seed(b"\x41" * 32, TEST_VECTOR_KEY_LABEL, "root A member 1")
ROOT_A_2 = keypair_from_seed(b"\x42" * 32, TEST_VECTOR_KEY_LABEL, "root A member 2")
ACTIVE_A = keypair_from_seed(b"\x43" * 32, TEST_VECTOR_KEY_LABEL, "active A")
ROOT_B_1 = keypair_from_seed(b"\x44" * 32, TEST_VECTOR_KEY_LABEL, "root B member 1")
ACTIVE_B = keypair_from_seed(b"\x45" * 32, TEST_VECTOR_KEY_LABEL, "active B")


def fingerprint(
    id_x: bytes,
    root_x: list[KeyPair],
    active_x: KeyPair,
    id_y: bytes,
    root_y: list[KeyPair],
    active_y: KeyPair,
) -> tuple[bytes, bytes]:
    """§9.11: the block for the lower identifier comes first."""
    first = (id_x, root_x, active_x)
    second = (id_y, root_y, active_y)
    if id_y < id_x:
        first, second = second, first
    parts = [b"SCP-KEY-CONTINUITY-V1:"]
    for identifier, root_set, active in (first, second):
        parts.append(fixed_field(identifier))
        parts.append(u32(len(root_set)))
        parts.extend(fixed_field(member.compressed) for member in root_set)
        parts.append(fixed_field(active.compressed))
    preimage = b"".join(parts)
    return preimage, sha256(preimage)


def emit_fingerprint() -> None:
    section("§25.9 Key-continuity fingerprint")
    emit_hex("fingerprint.identifier_a", IDENTIFIER_A)
    emit_hex("fingerprint.identifier_b", IDENTIFIER_B)
    emit_hex("fingerprint.root_a_member_1", ROOT_A_1.compressed)
    emit_hex("fingerprint.root_a_member_2", ROOT_A_2.compressed)
    emit_hex("fingerprint.active_a", ACTIVE_A.compressed)
    emit_hex("fingerprint.root_b_member_1", ROOT_B_1.compressed)
    emit_hex("fingerprint.active_b", ACTIVE_B.compressed)
    emit(
        "fingerprint.lower_identifier",
        "A" if IDENTIFIER_A < IDENTIFIER_B else "B",
    )

    preimage, digest = fingerprint(
        IDENTIFIER_A,
        [ROOT_A_1, ROOT_A_2],
        ACTIVE_A,
        IDENTIFIER_B,
        [ROOT_B_1],
        ACTIVE_B,
    )
    emit("vector_20.preimage_len", len(preimage))
    emit_hex("vector_20.preimage", preimage)
    emit_hex("vector_20.fingerprint", digest)

    swapped_preimage, swapped_digest = fingerprint(
        IDENTIFIER_B,
        [ROOT_B_1],
        ACTIVE_B,
        IDENTIFIER_A,
        [ROOT_A_1, ROOT_A_2],
        ACTIVE_A,
    )
    assert swapped_preimage == preimage, "§9.11 ordering is not argument-order stable"
    emit_hex("vector_38.fingerprint", swapped_digest)


# ---------------------------------------------------------------------------
# §25.11 proposal ID, §25.12 HPKE info strings
# ---------------------------------------------------------------------------


def emit_proposal() -> None:
    section("§25.11 Governance proposal ID")
    action_bytes = json.dumps(
        {"AddMember": {"did": ID_NEW_MEMBER, "role": "member"}},
        separators=(",", ":"),
        sort_keys=False,
    ).encode()
    emit("vector_23.action_bytes_len", len(action_bytes))
    emit("vector_23.action_bytes_utf8", action_bytes.decode())
    emit_hex("vector_23.action_bytes", action_bytes)
    proposal_preimage = canonical_preimage(
        "SCP-PROPOSAL-V2:",
        var_field("gov-proposal-context"),
        var_field(ID_PROPOSER),
        var_field(action_bytes),
        u64(4),  # anchor_seq
        u64(7),  # expires_epoch
    )
    emit("vector_23.preimage_len", len(proposal_preimage))
    emit_hex("vector_23.preimage", proposal_preimage)
    emit_hex("vector_23.proposal_id", sha256(proposal_preimage))


def emit_hpke_info() -> None:
    section("§25.12 HPKE info strings")
    sender_info = (
        b"scp-sender-key-v1"
        + var_field("hpke-test-context")
        + var_field(ID_HPKE_SENDER)
        + u64(42)
    )
    access_info = (
        b"scp-access-key-v1"
        + var_field("hpke-test-context")
        + var_field(ID_HPKE_MEMBER)
        + u64(42)
    )
    emit("vector_24.info_len", len(sender_info))
    emit_hex("vector_24.info", sender_info)
    emit("vector_25.info_len", len(access_info))
    emit_hex("vector_25.info", access_info)
    assert sender_info != access_info, "the two info strings must differ"


# ---------------------------------------------------------------------------
# §25.13 Identity-link attestation, §25.20 trust attestation
# ---------------------------------------------------------------------------


def emit_identity_link_attestation() -> None:
    section("§25.13 Identity-link attestation")
    claim = mp_map(
        [
            ("platform", mp_str("google.com")),
            ("platform_handle", mp_str("alice@gmail.com")),
            ("link_type", mp_str("self_attestation")),
        ]
    )
    evidence = mp_map(
        [
            ("method", mp_str("oauth")),
            (
                "proof",
                mp_str(
                    '{"provider":"google.com","subject_id":"12345",'
                    '"verified_at":1700000000}'
                ),
            ),
            ("verified_at", mp_uint(1_700_000_000)),
        ]
    )
    revocation = mp_str("Active")
    emit_hex("vector_26.claim_msgpack", claim)
    emit_hex("vector_26.evidence_msgpack", evidence)
    emit_hex("vector_26.revocation_status_msgpack", revocation)
    sign_and_emit(
        "vector_26",
        canonical_preimage(
            "SCP-IDENTITY-LINK-ATTESTATION-V1:",
            var_field("att-001"),
            var_field("identity_link"),
            var_field(ID_ISSUER),
            var_field(ID_ISSUER),
            u64(1_700_000_000),
            absent_fixed(),
            var_field(claim),
            var_field(evidence),
            var_field(revocation),
        ),
    )


def emit_trust_attestation() -> None:
    section("§25.20 Trust attestation")
    jcs_claim = b'{"level":"gold","score":42}'
    revocation = mp_str("Active")
    emit("vector_34.claim_jcs_len", len(jcs_claim))
    emit_hex("vector_34.revocation_status_msgpack", revocation)
    sign_and_emit(
        "vector_34",
        canonical_preimage(
            "SCP-ATTESTATION-V1:",
            var_field("att-trust-001"),
            u16(4),
            var_field(ID_ISSUER),
            var_field(ID_SUBJECT),
            var_field(jcs_claim),
            absent_var(),
            u64(1_700_000_000),
            absent_fixed(),
            var_field(revocation),
        ),
    )


# ---------------------------------------------------------------------------
# §25.14 pseudonymization, §25.15 offer ID, §25.16 attestation ID
# ---------------------------------------------------------------------------


def emit_hash_only_vectors() -> None:
    section("§25.14 DID pseudonymization")
    pseudonym_preimage = canonical_preimage(
        "SCP-PSEUDONYM-V1:",
        var_field(b"test-pseudonym-key"),
        var_field("test-context-01"),
        var_field(ID_PSEUDONYMIZED_MEMBER),
    )
    emit("vector_27.preimage_len", len(pseudonym_preimage))
    emit_hex("vector_27.pseudonym_hash", sha256(pseudonym_preimage))

    section("§25.15 Outlet interface offer ID")
    offer_preimage = canonical_preimage(
        "SCP-OFFER-ID-V1:",
        var_field("source-ctx-01"),
        var_field("outlet-abc123"),
        var_field("target-ctx-02"),
        u64(1_700_000_000),
    )
    emit("vector_28.preimage_len", len(offer_preimage))
    emit_hex("vector_28.offer_id", sha256(offer_preimage))

    section("§25.16 Attestation ID")
    attestation_id_preimage = canonical_preimage(
        "SCP-ATTESTATION-ID-V1:",
        var_field(ID_ISSUER),
        var_field("google.com"),
        var_field("alice@gmail.com"),
        u64(1_700_000_000),
    )
    emit("vector_29.preimage_len", len(attestation_id_preimage))
    emit_hex("vector_29.attestation_id", sha256(attestation_id_preimage))


# ---------------------------------------------------------------------------
# §25.19 Per-context pseudonym derivation (§9.10.4, §9.10.4.A, §9.10.4.1)
# ---------------------------------------------------------------------------

PSEUDONYM_SECRET_SALT = b"scp-pseudonym-secret-v1"
PSEUDONYM_SCALAR_LABEL = b"SCP-PSEUDONYM-P256-V1"
PSEUDONYM_ROUTING_PREFIX = b"scp-pseudonym-routing-v1:"

PSEUDONYM_SEEDS = [
    ("vector_30", bytes.fromhex("01" * 32)),
    (
        "vector_31",
        bytes.fromhex(
            "9d0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        ),
    ),
]


def pseudonym_v1_public(identity_seed: bytes, context_id: bytes, name: str) -> bytes:
    """Returns the compressed v1 pseudonym point for an identity seed and context.

    The identity scalar comes from `identity_seed` under the §25.2 test-vector
    label, and the point follows the §9.10.4.A static (v1) recipe.
    """
    identity = keypair_from_seed(
        identity_seed, TEST_VECTOR_KEY_LABEL, f"{name} identity"
    )
    secret = hkdf(
        ikm=identity.private_bytes,
        salt=PSEUDONYM_SECRET_SALT,
        info=b"",
        length=32,
    )
    seed_v1 = hmac_sha256(secret, context_id + b"scp-pseudonym")
    return KeyPair(
        seed_to_scalar(seed_v1, PSEUDONYM_SCALAR_LABEL), f"{name} pseudonym v1"
    ).compressed


# The scp-client-wasm cross-target determinism test runs the §9.10.4.A recipe
# on native and on wasm32 against one golden. Its seed and context differ from
# Vectors 30 and 31, so a target that reproduced only those vectors (for
# example, through a lookup) would still fail it.
CROSS_TARGET_PSEUDONYM_SEED = bytes.fromhex("07" * 32)
CROSS_TARGET_PSEUDONYM_CONTEXT = b"scp-transport-kat-ctx"


def emit_cross_target_pseudonym() -> None:
    section("scp-client-wasm cross-target pseudonym golden (§9.10.4.A, v1)")
    emit_hex("cross_target.identity_seed", CROSS_TARGET_PSEUDONYM_SEED)
    emit("cross_target.context_id", CROSS_TARGET_PSEUDONYM_CONTEXT.decode())
    emit_hex(
        "cross_target.pseudonym_public_v1",
        pseudonym_v1_public(
            CROSS_TARGET_PSEUDONYM_SEED, CROSS_TARGET_PSEUDONYM_CONTEXT, "cross_target"
        ),
    )


def emit_pseudonym_derivation() -> None:
    section("§25.19 Per-context pseudonym derivation")
    context_id = "context-alpha"
    for label, seed in PSEUDONYM_SEEDS:
        identity = keypair_from_seed(seed, TEST_VECTOR_KEY_LABEL, f"{label} identity")
        secret = hkdf(
            ikm=identity.private_bytes,
            salt=PSEUDONYM_SECRET_SALT,
            info=b"",
            length=32,
        )
        seed_v1 = hmac_sha256(secret, context_id.encode() + b"scp-pseudonym")
        seed_v2 = hmac_sha256(
            secret, context_id.encode() + u64(1) + b"scp-pseudonym-v2"
        )
        key_v1 = KeyPair(
            seed_to_scalar(seed_v1, PSEUDONYM_SCALAR_LABEL), f"{label} pseudonym v1"
        )
        key_v2 = KeyPair(
            seed_to_scalar(seed_v2, PSEUDONYM_SCALAR_LABEL), f"{label} pseudonym v2"
        )
        emit_hex(f"{label}.identity_seed", seed)
        emit_hex(f"{label}.identity_scalar", identity.private_bytes)
        emit_hex(f"{label}.pseudonym_secret", secret)
        emit_hex(f"{label}.context_seed_v1", seed_v1)
        emit_hex(f"{label}.pseudonym_public_v1", key_v1.compressed)
        if key_v1.compressed != pseudonym_v1_public(seed, context_id.encode(), label):
            raise AssertionError(
                f"{label}: pseudonym_v1_public diverges from the vector"
            )
        emit_hex(
            f"{label}.routing_id_v1",
            sha256(PSEUDONYM_ROUTING_PREFIX + key_v1.compressed),
        )
        emit_hex(f"{label}.context_seed_v2", seed_v2)
        emit_hex(f"{label}.pseudonym_public_v2", key_v2.compressed)
        emit_hex(
            f"{label}.routing_id_v2",
            sha256(PSEUDONYM_ROUTING_PREFIX + key_v2.compressed),
        )


def emit_pseudonym_announcement() -> None:
    section("§25.19 Vector 36 pseudonym announcement wire format")
    wire = mp_map(
        [
            ("tag", mp_str("\0scp:pseudonym-announce:v1")),
            (
                "member_did",
                mp_str(ID_ANNOUNCING_MEMBER),
            ),
            ("pseudonym", mp_bin(b"\x42" * 32)),
        ]
    )
    emit("vector_36.member_did", ID_ANNOUNCING_MEMBER)
    emit("vector_36.other_member_did", ID_OTHER_MEMBER)
    emit_hex("vector_36.wire", wire)


# ---------------------------------------------------------------------------
# §25.23 KeyPackage attestation (§9.5.2, §9.18.7)
# ---------------------------------------------------------------------------

LEAF_ENCRYPTION_SEED = bytes.fromhex("33" * 32)
INIT_KEY_SEED = bytes.fromhex("11" * 32)
WRAPPING_KEY_SEED = bytes.fromhex("22" * 32)


KEY_ALGORITHM_ECDSA_P256_SHA256_ATTESTATION = 0x01  # §9.5.2 field 8, §9.18.17


def emit_keypackage_attestation() -> None:
    section("§25.23 KeyPackage attestation")
    leaf_signature_key = REF_KEY_2.uncompressed
    leaf_encryption = keypair_from_seed(
        LEAF_ENCRYPTION_SEED, TEST_VECTOR_KEY_LABEL, "leaf encryption key"
    )
    init = keypair_from_seed(INIT_KEY_SEED, TEST_VECTOR_KEY_LABEL, "init key")
    wrapping = keypair_from_seed(
        WRAPPING_KEY_SEED, TEST_VECTOR_KEY_LABEL, "wrapping key"
    )
    keys = [
        leaf_signature_key,
        leaf_encryption.uncompressed,
        init.uncompressed,
        wrapping.uncompressed,
    ]
    assert len(set(keys)) == 4, "the four bound leaf keys must be distinct"

    # §9.5.2's ten fields: `active_key` (field 7) is the key that signs the
    # attestation, §25.2's reference key, compressed; field 8 is
    # KEY_ALGORITHM_ECDSA_P256_SHA256 (ADR-066 decision 40).
    body_fields = (
        var_field(ID_LEAF_ATTESTER)
        + b"".join(fixed_field(key) for key in keys)
        + var_field("#active")
        + fixed_field(REF_KEY_1.compressed)
        + u8(KEY_ALGORITHM_ECDSA_P256_SHA256_ATTESTATION)
        + u64(1_700_000_000)
        + u64(1_700_086_400)
    )
    preimage = b"SCP-KEYPACKAGE-ATTESTATION-V1:" + body_fields
    assert len(preimage) == 411, len(preimage)
    emit_hex("vector_37.leaf_signature_key", leaf_signature_key)
    emit_hex("vector_37.leaf_encryption_key", leaf_encryption.uncompressed)
    emit_hex("vector_37.init_key", init.uncompressed)
    emit_hex("vector_37.wrapping_key", wrapping.uncompressed)
    digest = sign_and_emit("vector_37", preimage)
    signature = ecdsa_sign(REF_KEY_1.d, digest)
    extension_body = body_fields + signature
    assert len(extension_body) == 445, len(extension_body)
    emit_hex("vector_37.active_key", REF_KEY_1.compressed)
    emit("vector_37.extension_body_len", len(extension_body))
    emit_hex("vector_37.extension_body", extension_body)

    # The eight-field bytes the shipped code asserts until SCP-315 lands the
    # ten-field attestation of ADR-066 decision 40. This section carries no §25
    # heading, so spec 25 does not print it; it keeps those Rust literals
    # traceable to this generator meanwhile.
    section("Pre-decision-40 Vector 37 bytes that current code asserts until SCP-315")
    legacy_fields = (
        var_field(ID_LEAF_ATTESTER)
        + b"".join(fixed_field(key) for key in keys)
        + var_field("#active")
        + u64(1_700_000_000)
        + u64(1_700_086_400)
    )
    legacy_digest = sign_and_emit(
        "legacy_vector_37", b"SCP-KEYPACKAGE-ATTESTATION-V1:" + legacy_fields
    )
    legacy_body = legacy_fields + ecdsa_sign(REF_KEY_1.d, legacy_digest)
    emit("legacy_vector_37.extension_body_len", len(legacy_body))
    emit_hex("legacy_vector_37.extension_body", legacy_body)


# ---------------------------------------------------------------------------
# §25.25 Vectors of two deleted records
# ---------------------------------------------------------------------------

# §25.25's vectors were deleted on 2026-09-10 with the two records the
# 2026-08-25 ruling cut (09-security-model.md §9.5.2), so this script builds
# neither.


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# §25.26 Key-event preimages and indexed signatures
# (§9.7.4.2 definitions, §9.5, §9.18.2)
# ---------------------------------------------------------------------------

# The inception event's preimage is built here, in the field order §9.7.4.2's
# definitions fix. Vectors 41 and 42 pin its bytes, its digest, and the identifier
# that digest derives, then pin the indexed signature each form produces over it.

KIND_INCEPTION = 0x01
KIND_KEY_STATE = 0x02
ROLE_ROOT = 0x01
ROLE_ACTIVE = 0x02
ROLE_HOST = 0x03
CONDITION_CURRENT = 0x01
CUSTODY_PASSKEY = 0x01
KEY_ALGORITHM_ECDSA_P256_SHA256 = 0x01
CONTINUATION_COMMITMENT = 0x01
PREROTATION_SEPARATOR = b"SCP-PREROTATION-COMMITMENT-V1:"
KEL_EVENT_SEPARATOR = b"SCP-KEL-EVENT-V1:"
KEL_SEAL_SEPARATOR = b"SCP-KEL-SEAL-V1:"
KEL_ID_SEPARATOR = b"SCP-KEL-ID-V1:"
ZERO32 = bytes(32)

CONDITION_SUPERSEDED = 0x02

# The vector identity: a 1-of-1 root (§25.2's reference key), one #active key
# (§25.2's secondary key) and a 1-of-1 next set.
VECTOR_PREROTATION_POINT = REF_KEY_3.compressed


def key_state_entry(point: bytes, role: int, condition: int) -> bytes:
    """One 45-byte key-state entry, in §9.7.4.2's key-state snapshot order."""
    entry = (
        fixed_field(point)
        + u8(role)
        + u8(condition)
        + u64(0)
        + u8(CUSTODY_PASSKEY)
        + u8(KEY_ALGORITHM_ECDSA_P256_SHA256)
    )
    assert len(entry) == 45, len(entry)
    return entry


def host_key_state_entry(point: bytes, wrap: bytes, condition: int) -> bytes:
    """One 78-byte `Host` entry: the 45-byte entry, then the host wrapping key."""
    entry = key_state_entry(point, ROLE_HOST, condition) + fixed_field(wrap)
    assert len(entry) == 78, len(entry)
    return entry


def vector_key_state() -> bytes:
    """The key-state snapshot, in the order §9.7.4.2's definitions fix.

    The snapshot carries no next-set entry: each committed member's custody
    type and key algorithm travel beside the commitment they describe, in the
    continuation field of the commitment-fixing event.
    """
    return (
        u32(1)  # root threshold
        + u32(2)  # key count
        + key_state_entry(REF_KEY_1.compressed, ROLE_ROOT, CONDITION_CURRENT)
        + key_state_entry(REF_KEY_2.compressed, ROLE_ACTIVE, CONDITION_CURRENT)
        + u8(ROLE_ACTIVE)  # service-key role discriminator
        + fixed_field(ZERO32)  # delegator: non-delegated
    )


def inception_preimage(form: int) -> bytes:
    """The inception event's signed preimage, in §9.7.4.2's field order.

    Every kind carries all twelve fields. A field this kind does not carry is
    present with the sentinel §9.7.4.2's definitions fix: one `0x00` byte for
    `standing_root`, and `BE32(0)` for a count-prefixed list.
    """
    commitment = sha256(PREROTATION_SEPARATOR + VECTOR_PREROTATION_POINT)
    return (
        KEL_EVENT_SEPARATOR
        + u8(KIND_INCEPTION)  # 1. event_type
        + fixed_field(ZERO32)  # 2. identifier placeholder
        + u64(0)  # 3. sequence
        + fixed_field(ZERO32)  # 4. predecessor placeholder
        + u8(0)  # 5. standing_root: sentinel, the RootRecovery kind carries it
        + u32(1)
        + u8(0)  # 6. signer index list of the one root group
        + u32(1)
        + u8(form)  # 7. signature-form list of that group
        + u32(0)  # 8. revealed keys: sentinel, a reveal carries them
        + u32(1)
        + fixed_field(REF_KEY_1.compressed)
        + u32(1)  # 9. installed root set + threshold
        + vector_key_state()  # 10. key-state snapshot
        + u32(0)  # 11. key-event seals: sentinel, a KeyState carries them
        + u8(CONTINUATION_COMMITMENT)  # 12. continuation
        + u32(1)
        + fixed_field(commitment)
        + u8(CUSTODY_PASSKEY)  # the committed member's custody type
        + u8(KEY_ALGORITHM_ECDSA_P256_SHA256)  # and its key algorithm
        + u32(1)
    )


# The `KeyState` at sequence 1 of the same identity. It rotates `#active` from
# §25.2's secondary key to a fresh key and lists the secondary key
# `Superseded`, so R3's "a snapshot identical to its predecessor's" defect does
# not fire. It is the vector that pins the two composite sentinels:
# field 9, the installed root set and its threshold, writes `BE32(0)` and no
# trailing threshold, so its sentinel is four bytes and not eight; and field 12,
# the continuation, writes `BE32(0)` and never the one-byte `0x00`, because
# `0x00` is the registered live value declaring abandonment.
KEY_STATE_ACTIVE_KEY = keypair_from_seed(
    sha256(b"scp-25-key-state-active"), TEST_VECTOR_KEY_LABEL, "Vector 50 #active"
)
SEALED_EVENT_DIGEST = sha256(b"scp-25-sealed-delegate-event")


def rotated_key_state() -> bytes:
    """Vector 50's snapshot: the kept root, the `#active` key the event
    installs, then the dropped secondary key as `Superseded`."""
    return (
        u32(1)  # root threshold
        + u32(3)  # key count
        + key_state_entry(REF_KEY_1.compressed, ROLE_ROOT, CONDITION_CURRENT)
        + key_state_entry(KEY_STATE_ACTIVE_KEY.compressed, ROLE_ACTIVE, CONDITION_CURRENT)
        + key_state_entry(REF_KEY_2.compressed, ROLE_ACTIVE, CONDITION_SUPERSEDED)
        + u8(ROLE_ACTIVE)  # service-key role discriminator
        + fixed_field(ZERO32)  # delegator: non-delegated
    )


def key_state_preimage(
    identifier: bytes, predecessor_digest: bytes, snapshot: bytes | None = None
) -> bytes:
    """The `KeyState` event's signed preimage, in §9.7.4.2's field order.

    `snapshot` defaults to Vector 50's rotation of `#active`.
    """
    if snapshot is None:
        snapshot = rotated_key_state()
    return (
        KEL_EVENT_SEPARATOR
        + u8(KIND_KEY_STATE)  # 1. event_type
        + fixed_field(identifier)  # 2. identifier
        + u64(1)  # 3. sequence
        + fixed_field(predecessor_digest)  # 4. predecessor_digest
        + u8(0)  # 5. standing_root: sentinel, one 0x00 byte
        + u32(1)
        + u8(0)  # 6. signer index list of the one root group
        + u32(1)
        + u8(0x01)  # 7. signature-form list of that group: the raw form
        + u32(0)  # 8. revealed keys: sentinel, a reveal carries them
        + u32(0)  # 9. installed root set + threshold: composite sentinel, 4 bytes
        + snapshot  # 10. key-state snapshot
        + u32(1)  # 11. key-event seals, carried in substance
        + fixed_field(sha256(KEL_SEAL_SEPARATOR + SEALED_EVENT_DIGEST))
        + u32(0)  # 12. continuation: composite sentinel, 4 bytes, never 0x00
    )


def identifier_of(preimage: bytes) -> bytes:
    return sha256(KEL_ID_SEPARATOR + preimage)


# Set by emit_key_event_signatures(). Every reader of Vector 41's event and identifier:
# §25.23's emit_key_positions (Vector 80, both globals); §25.28's
# emit_commitment_and_service_record (Vectors 47 and 48) and emit_push_signing_bytes
# (Vector 70), which read the identifier; and §25.29's emit_reveal_ranking_and_text_form
# (Vectors 53 to 57, 68 and 69, both globals).
INCEPTION_DIGEST = b""
INCEPTION_IDENTIFIER = b""

WEBAUTHN_CHALLENGE_PREFIX = b"SCP-KEY-EVENT-V1:"
WEBAUTHN_RP_ID = b"ctx.network"
# Synthesized authenticatorData, in WebAuthn's own layout for an assertion:
#   rpIdHash (32) || flags (1) || signCount (4 big-endian).
# flags 0x05 sets user present (0x01) and user verified (0x04). §9.7.4.2's
# definitions require the user-presence bit and state no rule about the
# user-verification bit, so a conforming indexed signature may carry 0x01 here instead.
WEBAUTHN_FLAGS = 0x05
WEBAUTHN_SIGN_COUNT = 0
# Synthesized clientDataJSON: the exact byte string a browser serializes, with no
# whitespace and the member order a conforming client emits. A verifier parses it
# as RFC 8259 JSON and rejects a duplicate member name at any nesting level.
WEBAUTHN_ORIGIN = "https://ctx.network"


def b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def webauthn_authenticator_data() -> bytes:
    return (
        sha256(WEBAUTHN_RP_ID)
        + bytes([WEBAUTHN_FLAGS])
        + WEBAUTHN_SIGN_COUNT.to_bytes(4, "big")
    )


def webauthn_client_data_json(challenge: bytes) -> bytes:
    return (
        '{"type":"webauthn.get","challenge":"'
        + b64url_nopad(challenge)
        + '","origin":"'
        + WEBAUTHN_ORIGIN
        + '","crossOrigin":false}'
    ).encode()


def emit_key_event_signatures() -> None:
    section("§25.26 Key-event preimage and indexed signatures")

    # --- Vector 41: an inception whose one root signature takes the raw form. ---
    preimage_41 = inception_preimage(0x01)
    digest_41 = sha256(preimage_41)
    identifier_41 = identifier_of(preimage_41)
    emit("vector_41.form", "0x01")
    emit_hex("vector_41.root_key_compressed", REF_KEY_1.compressed)
    emit_hex("vector_41.active_key_compressed", REF_KEY_2.compressed)
    emit_hex("vector_41.prerotation_key_compressed", VECTOR_PREROTATION_POINT)
    emit_hex(
        "vector_41.prerotation_commitment",
        sha256(PREROTATION_SEPARATOR + VECTOR_PREROTATION_POINT),
    )
    emit("vector_41.key_state_bytes", len(vector_key_state()))
    emit("vector_41.preimage_len", len(preimage_41))
    emit_hex("vector_41.preimage", preimage_41)
    emit_hex("vector_41.preimage_digest", digest_41)
    emit_hex("vector_41.identifier", identifier_41)
    emit_hex("vector_41.routing_id", sha256(b"scp:did:" + identifier_41))
    # The other routing derivation of §9.7.4.2 R13 over the same identifier.
    emit_hex("vector_41.routing_id_svc", sha256(b"scp:svc:" + identifier_41))
    raw_sig = ecdsa_sign(REF_KEY_1.d, digest_41)
    assert ecdsa_verify(REF_KEY_1.point, digest_41, raw_sig)
    if _HAVE_CRYPTOGRAPHY:
        _verify_with_cryptography(REF_KEY_1, digest_41, raw_sig, "vector_41")
    assert int.from_bytes(raw_sig[32:], "big") * 2 <= N, "vector_41: high-s"
    emit("vector_41.indexed_signature_len", len(raw_sig))
    emit_hex("vector_41.indexed_signature", raw_sig)

    # --- Vector 42: an inception whose one root signature takes the assertion form. ---
    preimage_42 = inception_preimage(0x02)
    digest_42 = sha256(preimage_42)
    identifier_42 = identifier_of(preimage_42)
    assert preimage_42 != preimage_41, "the form list sits in the preimage"
    challenge = WEBAUTHN_CHALLENGE_PREFIX + digest_42
    auth_data = webauthn_authenticator_data()
    client_data = webauthn_client_data_json(challenge)
    signed_message = auth_data + sha256(client_data)
    assertion_digest = sha256(signed_message)
    assertion_sig = ecdsa_sign(REF_KEY_1.d, assertion_digest)
    assert ecdsa_verify(REF_KEY_1.point, assertion_digest, assertion_sig)
    if _HAVE_CRYPTOGRAPHY:
        _verify_with_cryptography(
            REF_KEY_1, assertion_digest, assertion_sig, "vector_42"
        )
    assert int.from_bytes(assertion_sig[32:], "big") * 2 <= N, "vector_42: high-s"
    indexed_signature = (
        u32(len(auth_data))
        + auth_data
        + u32(len(client_data))
        + client_data
        + assertion_sig
    )
    assert 37 <= len(auth_data) <= 256, "vector_42: authenticatorData bounds"
    assert 1 <= len(client_data) <= 512, "vector_42: MAX_CLIENT_DATA_JSON_BYTES"
    emit("vector_42.form", "0x02")
    emit("vector_42.preimage_len", len(preimage_42))
    emit_hex("vector_42.preimage", preimage_42)
    emit_hex("vector_42.preimage_digest", digest_42)
    emit_hex("vector_42.identifier", identifier_42)
    emit("vector_42.challenge_len", len(challenge))
    emit_hex("vector_42.challenge", challenge)
    emit("vector_42.challenge_b64url", b64url_nopad(challenge))
    emit_hex("vector_42.rp_id_hash", sha256(WEBAUTHN_RP_ID))
    emit("vector_42.authenticator_data_len", len(auth_data))
    emit_hex("vector_42.authenticator_data", auth_data)
    emit("vector_42.client_data_json_len", len(client_data))
    emit("vector_42.client_data_json", client_data.decode())
    emit_hex("vector_42.client_data_json_bytes", client_data)
    emit_hex("vector_42.client_data_hash", sha256(client_data))
    emit_hex("vector_42.signed_message", signed_message)
    emit_hex("vector_42.ecdsa_digest", assertion_digest)
    emit_hex("vector_42.signature", assertion_sig)
    emit("vector_42.indexed_signature_len", len(indexed_signature))
    emit_hex("vector_42.indexed_signature", indexed_signature)

    # --- Vector 50: a `KeyState` that pins both composite sentinels. ---
    preimage_50 = key_state_preimage(identifier_41, digest_41)
    digest_50 = sha256(preimage_50)
    emit("vector_50.kind", "0x02")
    emit("vector_50.sequence", 1)
    emit_hex("vector_50.identifier", identifier_41)
    emit_hex("vector_50.predecessor_digest", digest_41)
    emit_hex("vector_50.active_key_compressed", KEY_STATE_ACTIVE_KEY.compressed)
    emit_hex("vector_50.sealed_event_digest", SEALED_EVENT_DIGEST)
    emit_hex(
        "vector_50.key_event_seal",
        sha256(KEL_SEAL_SEPARATOR + SEALED_EVENT_DIGEST),
    )
    emit("vector_50.field_9_sentinel", "00000000")
    emit("vector_50.field_12_sentinel", "00000000")
    emit(
        "vector_50.key_state_bytes",
        len(rotated_key_state()),
    )
    emit("vector_50.preimage_len", len(preimage_50))
    emit_hex("vector_50.preimage", preimage_50)
    emit_hex("vector_50.preimage_digest", digest_50)
    # Field 9's sentinel is four bytes and never eight, and field 12's is four
    # bytes and never the one-byte `0x00`, which is the live abandonment value.
    assert preimage_50.count(b"\x00\x00\x00\x00") >= 2
    sig_50 = ecdsa_sign(REF_KEY_1.d, digest_50)
    assert ecdsa_verify(REF_KEY_1.point, digest_50, sig_50)
    if _HAVE_CRYPTOGRAPHY:
        _verify_with_cryptography(REF_KEY_1, digest_50, sig_50, "vector_50")
    assert int.from_bytes(sig_50[32:], "big") * 2 <= N, "vector_50: high-s"
    emit("vector_50.indexed_signature_len", len(sig_50))
    emit_hex("vector_50.indexed_signature", sig_50)

    emit_host_key_state(identifier_41, digest_41, preimage_50)

    global INCEPTION_DIGEST, INCEPTION_IDENTIFIER
    INCEPTION_DIGEST = digest_41
    INCEPTION_IDENTIFIER = identifier_41


# --- §25.26 Vector 114: a `KeyState` whose snapshot lists two `Host` entries ---
#
# Vector 50's event with two host keys installed `Current` after Vector 41's
# root member and `#active`, each followed by its host wrapping key. The host
# keys and wrapping keys are Vectors 109 and 111's, derived by the same rule,
# so the vector needs no new seed.
def host_vector_keys() -> list[tuple[KeyPair, KeyPair]]:
    """(host key, host wrapping key) for the admin, then the member operator."""
    return [
        (
            keypair_from_seed(
                REF_SEED_3, f"SCP test vector host key {name}".encode(), "host"
            ),
            keypair_from_seed(
                REF_SEED_3, f"SCP test vector host wrap key {name}".encode(), "wrap"
            ),
        )
        for name in ("admin", "member")
    ]


def emit_host_key_state(
    identifier: bytes, predecessor_digest: bytes, preimage_50: bytes
) -> None:
    hosts = host_vector_keys()
    snapshot = (
        u32(1)  # root threshold
        + u32(2 + len(hosts))  # key count
        + key_state_entry(REF_KEY_1.compressed, ROLE_ROOT, CONDITION_CURRENT)
        + key_state_entry(REF_KEY_2.compressed, ROLE_ACTIVE, CONDITION_CURRENT)
        + b"".join(
            host_key_state_entry(key.compressed, wrap.compressed, CONDITION_CURRENT)
            for key, wrap in hosts
        )
        + u8(ROLE_ACTIVE)  # service-key role discriminator
        + fixed_field(ZERO32)  # delegator: non-delegated
    )
    assert len(snapshot) == len(vector_key_state()) + 2 * 78
    preimage = key_state_preimage(identifier, predecessor_digest, snapshot)
    assert len(preimage) == len(preimage_50) - 45 + 2 * 78
    digest = sha256(preimage)
    for (key, wrap), name in zip(hosts, ("admin", "member")):
        emit_hex(f"vector_114.host_key_{name}", key.compressed)
        emit_hex(f"vector_114.host_wrap_key_{name}", wrap.compressed)
        entry = host_key_state_entry(key.compressed, wrap.compressed, CONDITION_CURRENT)
        emit_hex(f"vector_114.host_entry_{name}", entry)
    emit("vector_114.key_state_bytes", len(snapshot))
    emit("vector_114.preimage_len", len(preimage))
    emit_hex("vector_114.preimage", preimage)
    emit_hex("vector_114.preimage_digest", digest)
    sig = ecdsa_sign(REF_KEY_1.d, digest)
    assert ecdsa_verify(REF_KEY_1.point, digest, sig)
    if _HAVE_CRYPTOGRAPHY:
        _verify_with_cryptography(REF_KEY_1, digest, sig, "vector_114")
    assert int.from_bytes(sig[32:], "big") * 2 <= N, "vector_114: high-s"
    emit("vector_114.indexed_signature_len", len(sig))
    emit_hex("vector_114.indexed_signature", sig)


# --- §25.26 Vector 51: one key-state entry per registered `CustodyType` value ---
#
# Every other one-byte discriminator of the key-event preimage is registered
# with its value, and `CustodyType`'s nine are too (§9.7.4.2 definitions). The
# byte rides in every 45-byte key entry of the key-state snapshot, so it sits
# inside the inception preimage the identifier digests: two bindings numbering
# the nine differently derive two identifiers for one identity and each rejects
# every identity the other created. This fixture identity carries a 1-of-8 root
# and one `#active` key, so its snapshot's nine entries carry the nine values
# `0x01` through `0x09`, one each, and pin every byte.

CUSTODY_VALUES = (
    ("Passkey", 0x01),
    ("Fido2Token", 0x02),
    ("Hsm", 0x03),
    ("SecureEnclave", 0x04),
    ("AndroidKeystore", 0x05),
    ("EncryptedOfflineBackup", 0x06),
    ("ShamirShares", 0x07),
    ("PaperBackup", 0x08),
    ("Software", 0x09),
)

CUSTODY_ROOT_KEYS = tuple(
    keypair_from_seed(
        sha256(b"scp-25-custody-root-" + bytes([i])),
        TEST_VECTOR_KEY_LABEL,
        f"custody-registry root member {i}",
    )
    for i in range(8)
)
CUSTODY_ACTIVE_KEY = keypair_from_seed(
    sha256(b"scp-25-custody-active"), TEST_VECTOR_KEY_LABEL, "custody-registry #active"
)
CUSTODY_PREROTATION_KEY = keypair_from_seed(
    sha256(b"scp-25-custody-prerotation"),
    TEST_VECTOR_KEY_LABEL,
    "custody-registry pre-rotation",
)
# The `KeyState` rotates `#active` to this key, in the same `Software` custody,
# and lists the inception's `#active` `Superseded` after it.
CUSTODY_NEXT_ACTIVE_KEY = keypair_from_seed(
    sha256(b"scp-25-custody-next-active"),
    TEST_VECTOR_KEY_LABEL,
    "custody-registry rotated #active",
)


def custody_active_entry(key: KeyPair, condition: int) -> bytes:
    return (
        fixed_field(key.compressed)
        + u8(ROLE_ACTIVE)
        + u8(condition)
        + u64(0)
        + u8(CUSTODY_VALUES[8][1])
        + u8(KEY_ALGORITHM_ECDSA_P256_SHA256)
    )


def custody_key_state(rotated: bool) -> bytes:
    """The custody-registry identity's snapshot: nine entries carrying the nine
    custody bytes, then, in the rotating `KeyState`, the dropped `#active`."""
    entries = b""
    for index, key in enumerate(CUSTODY_ROOT_KEYS):
        entries += (
            fixed_field(key.compressed)
            + u8(ROLE_ROOT)
            + u8(CONDITION_CURRENT)
            + u64(0)
            + u8(CUSTODY_VALUES[index][1])
            + u8(KEY_ALGORITHM_ECDSA_P256_SHA256)
        )
    if rotated:
        entries += custody_active_entry(CUSTODY_NEXT_ACTIVE_KEY, CONDITION_CURRENT)
        entries += custody_active_entry(CUSTODY_ACTIVE_KEY, CONDITION_SUPERSEDED)
    else:
        entries += custody_active_entry(CUSTODY_ACTIVE_KEY, CONDITION_CURRENT)
    count = 10 if rotated else 9
    assert len(entries) == count * 45, len(entries)
    return (
        u32(1)  # root threshold: 1 of 8
        + u32(count)  # key count
        + entries
        + u8(ROLE_ACTIVE)  # service-key role discriminator
        + fixed_field(ZERO32)  # delegator: non-delegated
    )


def custody_inception_preimage() -> bytes:
    commitment = sha256(PREROTATION_SEPARATOR + CUSTODY_PREROTATION_KEY.compressed)
    installed_root = u32(8)
    for key in CUSTODY_ROOT_KEYS:
        installed_root += fixed_field(key.compressed)
    installed_root += u32(1)
    return (
        KEL_EVENT_SEPARATOR
        + u8(KIND_INCEPTION)
        + fixed_field(ZERO32)
        + u64(0)
        + fixed_field(ZERO32)
        + u8(0)
        + u32(1)
        + u8(0)  # the root group names member 0
        + u32(1)
        + u8(0x01)  # the raw form
        + u32(0)
        + installed_root
        + custody_key_state(rotated=False)
        + u32(0)
        + u8(CONTINUATION_COMMITMENT)
        + u32(1)
        + fixed_field(commitment)
        + u8(CUSTODY_PASSKEY)
        + u8(KEY_ALGORITHM_ECDSA_P256_SHA256)
        + u32(1)
    )


def custody_key_state_preimage(identifier: bytes, predecessor_digest: bytes) -> bytes:
    return (
        KEL_EVENT_SEPARATOR
        + u8(KIND_KEY_STATE)
        + fixed_field(identifier)
        + u64(1)
        + fixed_field(predecessor_digest)
        + u8(0)
        + u32(1)
        + u8(0)
        + u32(1)
        + u8(0x01)
        + u32(0)
        + u32(0)  # field 9: composite sentinel
        + custody_key_state(rotated=True)
        + u32(0)  # field 11: no seal
        + u32(0)  # field 12: composite sentinel
    )


def emit_custody_registry_key_state() -> None:
    inception = custody_inception_preimage()
    inception_digest = sha256(inception)
    identifier = identifier_of(inception)
    preimage = custody_key_state_preimage(identifier, inception_digest)
    digest = sha256(preimage)

    emit("vector_51.root_set_size", len(CUSTODY_ROOT_KEYS))
    emit("vector_51.root_threshold", 1)
    for index, (name, value) in enumerate(CUSTODY_VALUES):
        key = CUSTODY_ROOT_KEYS[index] if index < 8 else CUSTODY_ACTIVE_KEY
        emit(f"vector_51.custody.{name}", f"0x{value:02x}")
        emit_hex(f"vector_51.key.{name}", key.compressed)
    emit_hex("vector_51.prerotation_key_compressed", CUSTODY_PREROTATION_KEY.compressed)
    emit_hex("vector_51.rotated_active_key", CUSTODY_NEXT_ACTIVE_KEY.compressed)
    emit("vector_51.inception_commitment_custody", f"0x{CUSTODY_PASSKEY:02x}")
    emit("vector_51.inception_commitment_key_algorithm", f"0x{KEY_ALGORITHM_ECDSA_P256_SHA256:02x}")
    emit("vector_51.inception_preimage_len", len(inception))
    emit_hex("vector_51.inception_preimage", inception)
    emit_hex("vector_51.inception_preimage_digest", inception_digest)
    emit_hex("vector_51.identifier", identifier)
    emit_hex("vector_51.routing_id", sha256(b"scp:did:" + identifier))
    # The inception's root group names member 0 in the raw form, so its
    # signature field is one 64-byte r || s over the inception digest.
    inception_sig = ecdsa_sign(CUSTODY_ROOT_KEYS[0].d, inception_digest)
    assert ecdsa_verify(CUSTODY_ROOT_KEYS[0].point, inception_digest, inception_sig)
    if _HAVE_CRYPTOGRAPHY:
        _verify_with_cryptography(
            CUSTODY_ROOT_KEYS[0], inception_digest, inception_sig, "vector_51.inception"
        )
    assert int.from_bytes(inception_sig[32:], "big") * 2 <= N, "vector_51.inception: high-s"
    emit("vector_51.inception_indexed_signature_len", len(inception_sig))
    emit_hex("vector_51.inception_indexed_signature", inception_sig)
    emit(
        "vector_51.key_state_bytes", len(custody_key_state(rotated=True))
    )
    emit("vector_51.preimage_len", len(preimage))
    emit_hex("vector_51.preimage", preimage)
    emit_hex("vector_51.preimage_digest", digest)
    # Entry i of the snapshot carries registered custody byte i, so each of the
    # nine appears; the rotated snapshot's tenth entry, the superseded #active,
    # carries Software (0x09) a second time.
    snapshot = custody_key_state(rotated=True)
    for index, (_name, value) in enumerate(CUSTODY_VALUES):
        offset = 8 + index * 45 + 33 + 1 + 1 + 8
        assert snapshot[offset] == value, (index, snapshot[offset], value)
    sig = ecdsa_sign(CUSTODY_ROOT_KEYS[0].d, digest)
    assert ecdsa_verify(CUSTODY_ROOT_KEYS[0].point, digest, sig)
    if _HAVE_CRYPTOGRAPHY:
        _verify_with_cryptography(CUSTODY_ROOT_KEYS[0], digest, sig, "vector_51")
    assert int.from_bytes(sig[32:], "big") * 2 <= N, "vector_51: high-s"
    emit("vector_51.indexed_signature_len", len(sig))
    emit_hex("vector_51.indexed_signature", sig)


def jcs(value: object) -> bytes:
    """RFC 8785 canonical JSON over an ASCII fixture.

    Members sort by key, no insignificant whitespace, integers as integers.
    """
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# §25.28 The pre-rotation commitment and the service record
# (§9.7.4.2 definitions, `03-identity.md` §3.10.13, §9.18.2)
# ---------------------------------------------------------------------------

SERVICE_RECORD_SEPARATOR = "SCP-SERVICE-RECORD-V1:"
SERVICE_RECORD_SEQUENCE = 4
SERVICE_RECORD_NODE_TYPE = "SCPNode"
SERVICE_RECORD_PRIVATE_STATE_TYPE = "IdentityPrivateState"

ServiceRecordEntry = tuple[str, str, str]


def service_record_entries() -> list[ServiceRecordEntry]:
    """Four entries in the order a record carries them, as (id, type,
    serviceEndpoint).

    Every entry type encodes its three strings under §9.5.1's variable-length
    rule, in the order id, type, serviceEndpoint, and nothing after them
    (`03-identity.md` §3.10.13). Entry 3's endpoint carries a query, so it has
    no canonical form under `09-security-model.md` §9.18.2 step 3: the
    signature covers it, and a reader routes to no node for that entry
    (`18-addressability-and-deployment.md` §18.2.1)."""
    return [
        ("#scp-node-1", SERVICE_RECORD_NODE_TYPE, "wss://node.example.com/scp/v1"),
        ("#scp-node-2", SERVICE_RECORD_NODE_TYPE, "wss://node2.example.com/scp/v1"),
        (
            "#private-state-1",
            SERVICE_RECORD_PRIVATE_STATE_TYPE,
            "wss://node.example.com/scp/v1",
        ),
        ("#scp-node-3", SERVICE_RECORD_NODE_TYPE, "wss://node3.example.com/scp/v1?region=eu"),
    ]


def service_record_entries_field(entries: list[ServiceRecordEntry]) -> bytes:
    """The `entries` field: a 4-byte count, then each entry's three strings and
    nothing after them."""
    body = b""
    for entry in entries:
        assert len(entry) == 3 and all(isinstance(text, str) for text in entry), entry
        entry_id, entry_type, endpoint = entry
        body += var_field(entry_id) + var_field(entry_type) + var_field(endpoint)
    return u32(len(entries)) + body


def emit_commitment_and_service_record() -> None:
    section("§25.28 Pre-rotation commitment and service record")

    # --- Vector 47: the pre-rotation commitment over two distinct points. ---
    # The commitment is SHA-256 over the separator and one 33-byte SEC1
    # compressed point carrying no length prefix (§9.7.4.2 definitions).
    for label, key in (("vector_47a", REF_KEY_3), ("vector_47b", REF_KEY_2)):
        point = key.compressed
        commitment = sha256(PREROTATION_SEPARATOR + point)
        emit(f"{label}.key_name", key.name)
        emit_hex(f"{label}.pre_rotation_public_key", point)
        emit(f"{label}.preimage_len", len(PREROTATION_SEPARATOR) + len(point))
        emit_hex(f"{label}.preimage", PREROTATION_SEPARATOR + point)
        emit_hex(f"{label}.commitment", commitment)
    assert sha256(PREROTATION_SEPARATOR + REF_KEY_3.compressed) != sha256(
        PREROTATION_SEPARATOR + REF_KEY_2.compressed
    ), "vector_47: two points must give two commitments"

    # --- Vector 48: a service record signed by the designated operational key. ---
    # The vector identity of §25.26 designates #active for the service-record
    # role, and §25.2's secondary key is that key.
    identifier = INCEPTION_IDENTIFIER
    assert len(identifier) == 32, "vector_48 runs after Vector 41 fixes the identifier"
    record_entries = service_record_entries()
    entries = service_record_entries_field(record_entries)
    fields = fixed_field(identifier) + u64(SERVICE_RECORD_SEQUENCE) + entries
    emit_hex("vector_48.identifier", identifier)
    emit("vector_48.sequence", SERVICE_RECORD_SEQUENCE)
    emit("vector_48.entry_count", len(record_entries))
    for index, (entry_id, entry_type, endpoint) in enumerate(record_entries):
        emit(f"vector_48.entry_{index}.id", entry_id)
        emit(f"vector_48.entry_{index}.type", entry_type)
        emit(f"vector_48.entry_{index}.serviceEndpoint", endpoint)
    emit("vector_48.entries_len", len(entries))
    emit_hex("vector_48.entries", entries)
    emit("vector_48.field_bytes", len(fields))
    emit_hex("vector_48.routing_id", sha256(b"scp:svc:" + identifier))
    sign_and_emit(
        "vector_48",
        canonical_preimage(SERVICE_RECORD_SEPARATOR, fields),
        REF_KEY_2,
    )
    emit("vector_48.object_bytes", len(fields) + 64)


# --- §25.29 reveal-authorized events, one R6 ranking, and the text form ---
#
# Every event below extends Vector 41's identity at sequence 1, so the standing
# commitment each reveal consumes is the one Vector 41's inception fixed, over
# the tertiary reference key (§25.2), and the standing root at each event's
# predecessor is Vector 41's one-member root, the reference key.

KIND_COMMITMENT_ROLLOVER = 0x03
KIND_ROOT_RECOVERY = 0x04
STANDING_ROOT_COSIGNS = 0x01
STANDING_ROOT_LOST = 0x02
FORM_RAW = 0x01

ROLLOVER_NEXT_KEY = keypair_from_seed(
    sha256(b"scp-25-rollover-next"), TEST_VECTOR_KEY_LABEL, "rollover next member"
)
COSIGNS_ROOT_KEY = keypair_from_seed(
    sha256(b"scp-25-recovery-cosigns-root"), TEST_VECTOR_KEY_LABEL, "CoSigns K' member"
)
COSIGNS_ACTIVE_KEY = keypair_from_seed(
    sha256(b"scp-25-recovery-cosigns-active"), TEST_VECTOR_KEY_LABEL, "CoSigns #active"
)
COSIGNS_NEXT_KEY = keypair_from_seed(
    sha256(b"scp-25-recovery-cosigns-next"),
    TEST_VECTOR_KEY_LABEL,
    "CoSigns next member",
)
LOST_ROOT_KEY = keypair_from_seed(
    sha256(b"scp-25-recovery-lost-root"), TEST_VECTOR_KEY_LABEL, "Lost K' member"
)
LOST_ACTIVE_KEY = keypair_from_seed(
    sha256(b"scp-25-recovery-lost-active"), TEST_VECTOR_KEY_LABEL, "Lost #active"
)
LOST_NEXT_KEY = keypair_from_seed(
    sha256(b"scp-25-recovery-lost-next"), TEST_VECTOR_KEY_LABEL, "Lost next member"
)


def one_member_group() -> bytes:
    """A signer index list naming member 0, or a form list naming the raw form."""
    return u32(1) + u8(0)


def one_raw_form() -> bytes:
    return u32(1) + u8(FORM_RAW)


def commitment_continuation(next_key: KeyPair) -> bytes:
    return (
        u8(CONTINUATION_COMMITMENT)
        + u32(1)
        + fixed_field(sha256(PREROTATION_SEPARATOR + next_key.compressed))
        + u8(CUSTODY_PASSKEY)
        + u8(KEY_ALGORITHM_ECDSA_P256_SHA256)
        + u32(1)
    )


def rollover_preimage(identifier: bytes, predecessor: bytes) -> bytes:
    """A `CommitmentRollover`: the reveal group, then the standing-root group."""
    return (
        KEL_EVENT_SEPARATOR
        + u8(KIND_COMMITMENT_ROLLOVER)  # 1
        + fixed_field(identifier)  # 2
        + u64(1)  # 3
        + fixed_field(predecessor)  # 4
        + u8(0)  # 5. standing_root: sentinel
        + one_member_group()  # 6. reveal group's index list
        + one_member_group()  # 6. standing-root group's index list
        + one_raw_form()  # 7. reveal group's form list
        + one_raw_form()  # 7. standing-root group's form list
        + u32(1)
        + fixed_field(REF_KEY_3.compressed)  # 8. the revealed key
        + u32(0)  # 9. installed root set: composite sentinel
        + u32(0)  # 10. key-state snapshot: sentinel
        + u32(0)  # 11. key-event seals: sentinel
        + commitment_continuation(ROLLOVER_NEXT_KEY)  # 12
    )


CONTINUATION_ABANDONS = 0x00
CONDITION_COMPROMISED = 0x04
# Vector 69's `Compromised{from: N}` position: the event's own sequence, the
# largest N R8 admits on an event at sequence 1.
COMPROMISED_FROM = 1
COMPROMISE_ACTIVE_KEY = keypair_from_seed(
    sha256(b"scp-25-compromise-active"), TEST_VECTOR_KEY_LABEL, "post-compromise #active"
)


def abandoning_rollover_preimage(identifier: bytes, predecessor: bytes) -> bytes:
    """Vector 68: Vector 53's `CommitmentRollover` with field 12 declaring
    abandonment, the one-byte `0x00` and nothing after it."""
    pre = rollover_preimage(identifier, predecessor)
    fixed = commitment_continuation(ROLLOVER_NEXT_KEY)
    assert pre.endswith(fixed)
    return pre[: -len(fixed)] + u8(CONTINUATION_ABANDONS)


def compromised_key_state() -> bytes:
    """Vector 69's snapshot: the kept root first, then the `#active` key the event
    installs, then the dropped `#active` key as `Compromised{from: 1}`."""
    compromised = (
        fixed_field(REF_KEY_2.compressed)
        + u8(ROLE_ACTIVE)
        + u8(CONDITION_COMPROMISED)
        + u64(COMPROMISED_FROM)
        + u8(CUSTODY_PASSKEY)
        + u8(KEY_ALGORITHM_ECDSA_P256_SHA256)
    )
    assert len(compromised) == 45
    return (
        u32(1)  # root threshold
        + u32(3)  # key count
        + key_state_entry(REF_KEY_1.compressed, ROLE_ROOT, CONDITION_CURRENT)
        + key_state_entry(COMPROMISE_ACTIVE_KEY.compressed, ROLE_ACTIVE, CONDITION_CURRENT)
        + compromised
        + u8(ROLE_ACTIVE)
        + fixed_field(ZERO32)
    )


def compromised_key_state_preimage(identifier: bytes, predecessor: bytes) -> bytes:
    """Vector 69: a `KeyState` at sequence 1 over Vector 41, root-signed, no seals."""
    return (
        KEL_EVENT_SEPARATOR
        + u8(KIND_KEY_STATE)  # 1
        + fixed_field(identifier)  # 2
        + u64(1)  # 3
        + fixed_field(predecessor)  # 4
        + u8(0)  # 5. standing_root: sentinel
        + one_member_group()  # 6. the root group's index list
        + one_raw_form()  # 7. the root group's form list
        + u32(0)  # 8. revealed keys: sentinel
        + u32(0)  # 9. installed root set: composite sentinel
        + compromised_key_state()  # 10
        + u32(0)  # 11. key-event seals: an empty list
        + u32(0)  # 12. continuation: composite sentinel
    )


def recovery_key_state(root: KeyPair, active: KeyPair) -> bytes:
    """The post-recovery snapshot: the current entries first, then one entry
    per key the event drops, each `Superseded` because a successor takes its role."""
    return (
        u32(1)  # root threshold
        + u32(4)  # key count
        + key_state_entry(root.compressed, ROLE_ROOT, CONDITION_CURRENT)
        + key_state_entry(active.compressed, ROLE_ACTIVE, CONDITION_CURRENT)
        + key_state_entry(REF_KEY_1.compressed, ROLE_ROOT, CONDITION_SUPERSEDED)
        + key_state_entry(REF_KEY_2.compressed, ROLE_ACTIVE, CONDITION_SUPERSEDED)
        + u8(ROLE_ACTIVE)
        + fixed_field(ZERO32)
    )


def recovery_preimage(
    identifier: bytes,
    predecessor: bytes,
    standing_root: int,
    root: KeyPair,
    active: KeyPair,
    next_key: KeyPair,
) -> bytes:
    """A `RootRecovery`: the reveal group, the K' group, and under `CoSigns`
    the standing-root group."""
    groups = 3 if standing_root == STANDING_ROOT_COSIGNS else 2
    return (
        KEL_EVENT_SEPARATOR
        + u8(KIND_ROOT_RECOVERY)  # 1
        + fixed_field(identifier)  # 2
        + u64(1)  # 3
        + fixed_field(predecessor)  # 4
        + u8(standing_root)  # 5
        + one_member_group() * groups  # 6. one index list per group
        + one_raw_form() * groups  # 7. one form list per group
        + u32(1)
        + fixed_field(REF_KEY_3.compressed)  # 8. the revealed key
        + u32(1)
        + fixed_field(root.compressed)
        + u32(1)  # 9. installed root set K' and its threshold
        + recovery_key_state(root, active)  # 10
        + u32(0)  # 11. key-event seals: sentinel
        + commitment_continuation(next_key)  # 12
    )


def sign_group(key: KeyPair, digest: bytes, label: str) -> bytes:
    sig = ecdsa_sign(key.d, digest)
    assert ecdsa_verify(key.point, digest, sig), label
    if _HAVE_CRYPTOGRAPHY:
        _verify_with_cryptography(key, digest, sig, label)
    assert int.from_bytes(sig[32:], "big") * 2 <= N, f"{label}: high-s"
    return sig


def rank_first_reveal(
    digest: bytes, signatures: list[bytes], root_group_index: int | None
) -> int:
    """R6 over a suffix whose first event reveals the standing commitment: rank 1
    where that event carries a root signature verifying against the root standing
    at its predecessor, which is Vector 41's reference key, and rank 2 otherwise."""
    if root_group_index is None:
        return 2
    return (
        1 if ecdsa_verify(REF_KEY_1.point, digest, signatures[root_group_index]) else 2
    )


def emit_reveal_ranking_and_text_form() -> None:
    section(
        "§25.29 Reveal-authorized events, an R6 ranking, and the identifier's text form"
    )
    identifier = INCEPTION_IDENTIFIER
    predecessor = INCEPTION_DIGEST
    standing = sha256(PREROTATION_SEPARATOR + REF_KEY_3.compressed)

    # --- Vector 53: a `CommitmentRollover`. ---
    pre53 = rollover_preimage(identifier, predecessor)
    d53 = sha256(pre53)
    reveal53 = sign_group(REF_KEY_3, d53, "vector_53.reveal")
    root53 = sign_group(REF_KEY_1, d53, "vector_53.standing_root")
    emit_hex("vector_53.identifier", identifier)
    emit_hex("vector_53.predecessor_digest", predecessor)
    emit_hex("vector_53.consumed_commitment", standing)
    emit_hex("vector_53.revealed_key", REF_KEY_3.compressed)
    emit_hex("vector_53.next_key", ROLLOVER_NEXT_KEY.compressed)
    emit_hex(
        "vector_53.next_commitment",
        sha256(PREROTATION_SEPARATOR + ROLLOVER_NEXT_KEY.compressed),
    )
    emit("vector_53.preimage_len", len(pre53))
    emit_hex("vector_53.preimage", pre53)
    emit_hex("vector_53.preimage_digest", d53)
    emit_hex("vector_53.reveal_signature", reveal53)
    emit_hex("vector_53.standing_root_signature", root53)
    emit("vector_53.signature_field_len", len(reveal53 + root53))
    emit_hex("vector_53.signature_field", reveal53 + root53)

    # --- Vector 54: a `RootRecovery{CoSigns}`. ---
    pre54 = recovery_preimage(
        identifier,
        predecessor,
        STANDING_ROOT_COSIGNS,
        COSIGNS_ROOT_KEY,
        COSIGNS_ACTIVE_KEY,
        COSIGNS_NEXT_KEY,
    )
    d54 = sha256(pre54)
    sigs54 = [
        sign_group(REF_KEY_3, d54, "vector_54.reveal"),
        sign_group(COSIGNS_ROOT_KEY, d54, "vector_54.installed_root"),
        sign_group(REF_KEY_1, d54, "vector_54.standing_root"),
    ]
    emit_hex("vector_54.installed_root_key", COSIGNS_ROOT_KEY.compressed)
    emit_hex("vector_54.active_key", COSIGNS_ACTIVE_KEY.compressed)
    emit_hex("vector_54.next_key", COSIGNS_NEXT_KEY.compressed)
    emit_hex(
        "vector_54.next_commitment",
        sha256(PREROTATION_SEPARATOR + COSIGNS_NEXT_KEY.compressed),
    )
    emit(
        "vector_54.key_state_bytes",
        len(recovery_key_state(COSIGNS_ROOT_KEY, COSIGNS_ACTIVE_KEY)),
    )
    emit("vector_54.preimage_len", len(pre54))
    emit_hex("vector_54.preimage", pre54)
    emit_hex("vector_54.preimage_digest", d54)
    emit_hex("vector_54.reveal_signature", sigs54[0])
    emit_hex("vector_54.installed_root_signature", sigs54[1])
    emit_hex("vector_54.standing_root_signature", sigs54[2])
    emit("vector_54.signature_field_len", len(b"".join(sigs54)))
    emit_hex("vector_54.signature_field", b"".join(sigs54))

    # --- Vector 55: a `RootRecovery{Lost}`. ---
    pre55 = recovery_preimage(
        identifier,
        predecessor,
        STANDING_ROOT_LOST,
        LOST_ROOT_KEY,
        LOST_ACTIVE_KEY,
        LOST_NEXT_KEY,
    )
    d55 = sha256(pre55)
    sigs55 = [
        sign_group(REF_KEY_3, d55, "vector_55.reveal"),
        sign_group(LOST_ROOT_KEY, d55, "vector_55.installed_root"),
    ]
    emit_hex("vector_55.installed_root_key", LOST_ROOT_KEY.compressed)
    emit_hex("vector_55.active_key", LOST_ACTIVE_KEY.compressed)
    emit_hex("vector_55.next_key", LOST_NEXT_KEY.compressed)
    emit_hex(
        "vector_55.next_commitment",
        sha256(PREROTATION_SEPARATOR + LOST_NEXT_KEY.compressed),
    )
    emit("vector_55.preimage_len", len(pre55))
    emit_hex("vector_55.preimage", pre55)
    emit_hex("vector_55.preimage_digest", d55)
    emit_hex("vector_55.reveal_signature", sigs55[0])
    emit_hex("vector_55.installed_root_signature", sigs55[1])
    emit("vector_55.signature_field_len", len(b"".join(sigs55)))
    emit_hex("vector_55.signature_field", b"".join(sigs55))

    # --- Vector 56: R6 ranks Vector 54's suffix 1 and Vector 55's suffix 2. ---
    rank54 = rank_first_reveal(d54, sigs54, 2)
    rank55 = rank_first_reveal(d55, sigs55, None)
    assert (rank54, rank55) == (1, 2), (rank54, rank55)
    emit_hex("vector_56.shared_prefix_head", predecessor)
    emit_hex("vector_56.standing_commitment", standing)
    emit_hex("vector_56.suffix_a_head", d54)
    emit("vector_56.suffix_a_rank", rank54)
    emit_hex("vector_56.suffix_b_head", d55)
    emit("vector_56.suffix_b_rank", rank55)
    emit_hex("vector_56.winner", d54)

    # --- Vector 57: the identifier's text form. ---
    text = scp_text_form(identifier)
    assert len(text) == 56 and text == text.lower() and "=" not in text
    assert base64.b32decode(text[4:].upper() + "====") == identifier
    emit_hex("vector_57.identifier", identifier)
    emit("vector_57.text_form", text)
    emit("vector_57.text_form_len", len(text))
    emit("vector_57.rejected_uppercase", "scp:" + text[4:].upper())
    emit("vector_57.rejected_padded", text + "====")

    # --- Vector 68: a root-co-signed `CommitmentRollover` that abandons. ---
    pre68 = abandoning_rollover_preimage(identifier, predecessor)
    d68 = sha256(pre68)
    reveal68 = sign_group(REF_KEY_3, d68, "vector_68.reveal")
    root68 = sign_group(REF_KEY_1, d68, "vector_68.standing_root")
    emit_hex("vector_68.consumed_commitment", standing)
    emit("vector_68.continuation", f"0x{CONTINUATION_ABANDONS:02x}")
    emit("vector_68.preimage_len", len(pre68))
    emit_hex("vector_68.preimage", pre68)
    emit_hex("vector_68.preimage_digest", d68)
    emit_hex("vector_68.reveal_signature", reveal68)
    emit_hex("vector_68.standing_root_signature", root68)
    emit("vector_68.signature_field_len", len(reveal68 + root68))
    emit_hex("vector_68.signature_field", reveal68 + root68)

    # --- Vector 69: a `KeyState` carrying `Compromised{from: 1}`. ---
    pre69 = compromised_key_state_preimage(identifier, predecessor)
    d69 = sha256(pre69)
    root69 = sign_group(REF_KEY_1, d69, "vector_69.root")
    emit_hex("vector_69.installed_active_key", COMPROMISE_ACTIVE_KEY.compressed)
    emit_hex("vector_69.compromised_key", REF_KEY_2.compressed)
    emit("vector_69.compromised_from", COMPROMISED_FROM)
    emit("vector_69.key_state_bytes", len(compromised_key_state()))
    emit("vector_69.preimage_len", len(pre69))
    emit_hex("vector_69.preimage", pre69)
    emit_hex("vector_69.preimage_digest", d69)
    emit_hex("vector_69.root_signature", root69)


# ---------------------------------------------------------------------------
# §25.30 WebPush vectors 59-60 (`10-infrastructure-and-self-hosting.md`
# §10.7.1, `22-human-readable-addressing.md` §22.11.4)
#
# AES-128 (FIPS 197) and GCM (NIST SP 800-38D) in pure Python, so the RFC 8291
# message encryption below needs nothing outside the standard library. The
# self-test reproduces FIPS 197 Appendix C.1, the GCM test case with a zero
# key and one zero block, and RFC 8291 Appendix A end to end, and checks
# against the `cryptography` package's AESGCM where that package imports.
# ---------------------------------------------------------------------------


def _aes_sbox() -> list[int]:
    sbox = [0] * 256
    p = q = 1
    while True:
        # p walks GF(2^8)* by multiplying by 3; q tracks the inverse of p.
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for shift in (1, 2, 3, 4):
            x ^= ((q << shift) | (q >> (8 - shift))) & 0xFF
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_AES_SBOX = _aes_sbox()


def _xtime(b: int) -> int:
    return ((b << 1) ^ 0x1B) & 0xFF if b & 0x80 else b << 1


def _aes128_expand(key: bytes) -> list[list[int]]:
    assert len(key) == 16
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(words[i - 1])
        if i % 4 == 0:
            t = [_AES_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], t)])
    return [[b for w in words[r * 4 : r * 4 + 4] for b in w] for r in range(11)]


def _aes256_expand(key: bytes) -> list[list[int]]:
    """FIPS 197 §5.2 key expansion for Nk = 8: 15 round keys."""
    assert len(key) == 32
    words = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for i in range(8, 60):
        t = list(words[i - 1])
        if i % 8 == 0:
            t = [_AES_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [_AES_SBOX[b] for b in t]
        words.append([a ^ b for a, b in zip(words[i - 8], t)])
    return [[b for w in words[r * 4 : r * 4 + 4] for b in w] for r in range(15)]


def _aes_round_tables() -> list[list[int]]:
    """SubBytes, ShiftRows and MixColumns of one state byte, by its row, as the
    big-endian column it adds to. One lookup per byte replaces the arithmetic, which
    took half of this script's run."""
    tables: list[list[int]] = [[], [], [], []]
    for s in _AES_SBOX:
        twice = _xtime(s)
        column = [twice, s, s, twice ^ s]
        for row in range(4):
            shifted = column[4 - row :] + column[: 4 - row]
            tables[row].append(int.from_bytes(bytes(shifted), "big"))
    return tables


_AES_T0, _AES_T1, _AES_T2, _AES_T3 = _aes_round_tables()


def aes128_encrypt_block(round_keys: list[list[int]], block: bytes) -> bytes:
    """One AES block under an expanded schedule; 11 round keys run AES-128 and
    15 run AES-256."""
    keys = [int.from_bytes(bytes(key), "big") for key in round_keys]
    s = (int.from_bytes(block, "big") ^ keys[0]).to_bytes(16, "big")
    for key in keys[1:-1]:
        state = 0
        for c in (0, 4, 8, 12):
            state = (
                state << 32
                | _AES_T0[s[c]]
                ^ _AES_T1[s[(c + 5) % 16]]
                ^ _AES_T2[s[(c + 10) % 16]]
                ^ _AES_T3[s[(c + 15) % 16]]
            )
        s = (state ^ key).to_bytes(16, "big")
    # The last round has no MixColumns.
    last = bytes(_AES_SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16))
    return (int.from_bytes(last, "big") ^ keys[-1]).to_bytes(16, "big")


def _gf128_mul(x: int, y: int) -> int:
    r = 0xE1 << 120
    z = 0
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= x
        x = (x >> 1) ^ r if x & 1 else x >> 1
    return z


def _aes_gcm_core(
    key: bytes, nonce: bytes, data: bytes, aad: bytes, decrypt: bool
) -> tuple[bytes, bytes]:
    """GCM (NIST SP 800-38D) under AES-128 or AES-256, 96-bit nonce. Returns
    the counter-mode output and the tag over the ciphertext."""
    assert len(nonce) == 12
    rk = _aes128_expand(key) if len(key) == 16 else _aes256_expand(key)
    h = int.from_bytes(aes128_encrypt_block(rk, bytes(16)), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    out = bytearray()
    for i in range(0, len(data), 16):
        counter = nonce + (2 + i // 16).to_bytes(4, "big")
        stream = aes128_encrypt_block(rk, counter)
        out += bytes(a ^ b for a, b in zip(data[i : i + 16], stream))
    ciphertext = data if decrypt else bytes(out)
    ghash = 0
    padded = (
        aad
        + bytes(-len(aad) % 16)
        + ciphertext
        + bytes(-len(ciphertext) % 16)
    )
    for i in range(0, len(padded), 16):
        ghash = _gf128_mul(ghash ^ int.from_bytes(padded[i : i + 16], "big"), h)
    lengths = (8 * len(aad)).to_bytes(8, "big") + (8 * len(ciphertext)).to_bytes(
        8, "big"
    )
    ghash = _gf128_mul(ghash ^ int.from_bytes(lengths, "big"), h)
    tag = bytes(
        a ^ b for a, b in zip(aes128_encrypt_block(rk, j0), ghash.to_bytes(16, "big"))
    )
    return bytes(out), tag


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """AES-128-GCM or AES-256-GCM by key length; returns C || tag."""
    assert len(key) in (16, 32)
    out, tag = _aes_gcm_core(key, nonce, plaintext, aad, decrypt=False)
    if _HAVE_CRYPTOGRAPHY:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        assert AESGCM(key).encrypt(nonce, plaintext, aad or None) == out + tag, (
            "the cryptography package computed a different AES-GCM output"
        )
    return out + tag


def aes_gcm_decrypt(key: bytes, nonce: bytes, sealed: bytes, aad: bytes) -> bytes | None:
    """AES-GCM open; None when the tag does not verify."""
    assert len(key) in (16, 32) and len(sealed) >= 16
    out, tag = _aes_gcm_core(key, nonce, sealed[:-16], aad, decrypt=True)
    return out if hmac.compare_digest(tag, sealed[-16:]) else None


def aes128_gcm_encrypt(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
) -> bytes:
    """AES-128-GCM, 96-bit nonce, optional associated data; returns C || tag."""
    assert len(key) == 16
    out, tag = _aes_gcm_core(key, nonce, plaintext, aad, decrypt=False)
    if _HAVE_CRYPTOGRAPHY:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        assert AESGCM(key).encrypt(nonce, plaintext, aad or None) == out + tag, (
            "the cryptography package computed a different AES-128-GCM output"
        )
    return out + tag


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def ecdh_p256(private: int, public: Point) -> bytes:
    assert on_curve(public), "RFC 8291 §7: the peer key must lie on P-256"
    shared = scalar_mult_jacobian(private, public)
    assert shared == scalar_mult_affine(private, public)
    return shared[0].to_bytes(32, "big")


WEBPUSH_RECORD_SIZE = 4096


def webpush_encrypt(
    plaintext: bytes,
    ua_public: bytes,
    auth: bytes,
    as_private: int,
    salt: bytes,
    rs: int = WEBPUSH_RECORD_SIZE,
) -> dict[str, bytes]:
    """RFC 8291 §3.4 and RFC 8188 §2: one aes128gcm record, no padding."""
    assert len(ua_public) == 65 and ua_public[0] == 0x04
    assert len(auth) == 16 and len(salt) == 16
    as_public = encode_uncompressed(scalar_mult_jacobian(as_private, G))
    ecdh_secret = ecdh_p256(as_private, decode_point(ua_public))
    prk_key = hmac_sha256(auth, ecdh_secret)
    key_info = b"WebPush: info\x00" + ua_public + as_public
    ikm = hmac_sha256(prk_key, key_info + b"\x01")
    prk = hmac_sha256(salt, ikm)
    cek = hmac_sha256(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = hmac_sha256(prk, b"Content-Encoding: nonce\x00\x01")[:12]
    record = plaintext + b"\x02"  # last-record delimiter, zero padding octets
    assert rs >= len(record) + 16 + 1, "RFC 8188 §2: the record must fit rs"
    ciphertext = aes128_gcm_encrypt(cek, nonce, record)
    header = salt + u32(rs) + bytes([len(as_public)]) + as_public
    return {
        "as_public": as_public,
        "ecdh_secret": ecdh_secret,
        "prk_key": prk_key,
        "ikm": ikm,
        "prk": prk,
        "cek": cek,
        "nonce": nonce,
        "header": header,
        "ciphertext": ciphertext,
        "body": header + ciphertext,
    }


# RFC 8291 Appendix A, verbatim.
RFC8291_PLAINTEXT = b"When I grow up, I want to be a watermelon"
RFC8291_AS_PRIVATE = b64url_decode("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
RFC8291_AS_PUBLIC = b64url_decode(
    "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
)
RFC8291_UA_PUBLIC = b64url_decode(
    "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
)
RFC8291_SALT = b64url_decode("DGv6ra1nlYgDCS1FRnbzlw")
RFC8291_AUTH = b64url_decode("BTBZMqHH6r4Tts7J_aSIgg")


def webpush_self_test() -> None:
    # FIPS 197 Appendix C.1.
    rk = _aes128_expand(bytes(range(16)))
    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert hexs(aes128_encrypt_block(rk, block)) == (
        "69c4e0d86a7b0430d8cdb78070b4c55a"
    ), "FIPS 197 C.1 mismatch"
    # GCM test case 2 of the GCM specification (zero key, zero IV, one zero
    # block).
    assert hexs(aes128_gcm_encrypt(bytes(16), bytes(12), bytes(16))) == (
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
    ), "GCM test case 2 mismatch"
    # FIPS 197 Appendix C.3 (AES-256), and GCM test case 14 (AES-256, zero key,
    # zero IV, one zero block), with its open and a tampered open.
    assert hexs(aes128_encrypt_block(_aes256_expand(bytes(range(32))), block)) == (
        "8ea2b7ca516745bfeafc49904b496089"
    ), "FIPS 197 C.3 mismatch"
    case14 = aes_gcm_encrypt(bytes(32), bytes(12), bytes(16), b"")
    assert hexs(case14) == (
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
    ), "GCM test case 14 mismatch"
    assert aes_gcm_decrypt(bytes(32), bytes(12), case14, b"") == bytes(16)
    assert aes_gcm_decrypt(bytes(32), bytes(12), case14[:-1] + b"\x00", b"") is None
    # RFC 8291 Appendix A end to end.
    out = webpush_encrypt(
        RFC8291_PLAINTEXT,
        RFC8291_UA_PUBLIC,
        RFC8291_AUTH,
        int.from_bytes(RFC8291_AS_PRIVATE, "big"),
        RFC8291_SALT,
    )
    assert out["as_public"] == RFC8291_AS_PUBLIC, "RFC 8291 A as_public mismatch"
    assert b64url(out["cek"]) == "oIhVW04MRdy2XN9CiKLxTg", "RFC 8291 A CEK mismatch"
    assert b64url(out["nonce"]) == "4h_95klXJ5E_qnoN", "RFC 8291 A NONCE mismatch"
    assert b64url(out["body"]) == (
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIg"
        "Dll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVB"
        "St2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
    ), "RFC 8291 A body mismatch"


WEBPUSH_ENDPOINT_MAX = 2048


def webpush_token(endpoint: str, p256dh: bytes, auth: bytes) -> bytes:
    """§22.11.4: BE32(len(endpoint)) || endpoint || p256dh (65) || auth (16)."""
    raw = endpoint.encode("ascii")
    assert 1 <= len(raw) <= WEBPUSH_ENDPOINT_MAX
    assert all(0x21 <= b <= 0x7E for b in raw)
    assert len(p256dh) == 65 and p256dh[0] == 0x04
    assert on_curve(decode_point(p256dh))
    assert len(auth) == 16
    return u32(len(raw)) + raw + p256dh + auth


def vapid_audience(endpoint: str) -> str:
    """RFC 8292 §2 and RFC 6454 §6.1: the push resource's origin."""
    from urllib.parse import urlsplit

    parts = urlsplit(endpoint)
    assert parts.scheme == "https" and parts.hostname
    host = parts.hostname
    if parts.port in (None, 443):
        return f"https://{host}"
    return f"https://{host}:{parts.port}"


WEBPUSH_ENDPOINT = "https://push.example.net/p/LBhhw0OohO-Wl4Oi971UGsB7sdQGUibx"
WEBPUSH_PORT_ENDPOINT = (
    "https://push.example.net:8443/p/LBhhw0OohO-Wl4Oi971UGsB7sdQGUibx"
)
WEBPUSH_PLAINTEXT = b'{"scp":"1"}'
WEBPUSH_JWT_EXP = 1_700_043_200
WEBPUSH_SUBJECT = "mailto:operator@relay.example"


def emit_webpush() -> None:
    section("§25.30 WebPush token, request body and VAPID JWT (vectors 59-60)")

    # --- Vector 59: the WebPush PushRegistration.token encoding. ---
    token = webpush_token(WEBPUSH_ENDPOINT, RFC8291_UA_PUBLIC, RFC8291_AUTH)
    assert len(token) == 4 + len(WEBPUSH_ENDPOINT) + 65 + 16
    emit("vector_59.endpoint", WEBPUSH_ENDPOINT)
    emit("vector_59.endpoint_len", len(WEBPUSH_ENDPOINT))
    emit_hex("vector_59.p256dh", RFC8291_UA_PUBLIC)
    emit_hex("vector_59.auth", RFC8291_AUTH)
    emit("vector_59.token_len", len(token))
    emit_hex("vector_59.token", token)
    emit("vector_59.max_token_len", 4 + WEBPUSH_ENDPOINT_MAX + 65 + 16)

    # --- Vector 60: the wake body and the VAPID Authorization header. ---
    out = webpush_encrypt(
        WEBPUSH_PLAINTEXT,
        RFC8291_UA_PUBLIC,
        RFC8291_AUTH,
        int.from_bytes(RFC8291_AS_PRIVATE, "big"),
        RFC8291_SALT,
    )
    assert len(out["body"]) == 86 + len(WEBPUSH_PLAINTEXT) + 1 + 16 == 114
    emit("vector_60.plaintext", WEBPUSH_PLAINTEXT.decode())
    emit_hex("vector_60.plaintext_hex", WEBPUSH_PLAINTEXT)
    emit_hex("vector_60.as_private", RFC8291_AS_PRIVATE)
    emit_hex("vector_60.as_public", out["as_public"])
    emit_hex("vector_60.salt", RFC8291_SALT)
    emit("vector_60.rs", WEBPUSH_RECORD_SIZE)
    emit_hex("vector_60.ecdh_secret", out["ecdh_secret"])
    emit_hex("vector_60.prk_key", out["prk_key"])
    emit_hex("vector_60.ikm", out["ikm"])
    emit_hex("vector_60.prk", out["prk"])
    emit_hex("vector_60.cek", out["cek"])
    emit_hex("vector_60.nonce", out["nonce"])
    emit_hex("vector_60.header", out["header"])
    emit_hex("vector_60.ciphertext", out["ciphertext"])
    emit("vector_60.body_len", len(out["body"]))
    emit_hex("vector_60.body", out["body"])

    aud = vapid_audience(WEBPUSH_ENDPOINT)
    assert aud == "https://push.example.net"
    assert vapid_audience(WEBPUSH_PORT_ENDPOINT) == "https://push.example.net:8443"
    jwt_header = b64url(b'{"typ":"JWT","alg":"ES256"}')
    claims = json.dumps(
        {"aud": aud, "exp": WEBPUSH_JWT_EXP, "sub": WEBPUSH_SUBJECT},
        separators=(",", ":"),
    ).encode()
    signing_input = (jwt_header + "." + b64url(claims)).encode("ascii")
    digest = sha256(signing_input)
    signature = ecdsa_sign(REF_KEY_1.d, digest)
    assert ecdsa_verify(REF_KEY_1.point, digest, signature)
    if _HAVE_CRYPTOGRAPHY:
        _verify_with_cryptography(REF_KEY_1, digest, signature, "vector_60.jwt")
    jwt = signing_input.decode("ascii") + "." + b64url(signature)
    k = b64url(REF_KEY_1.uncompressed)
    emit("vector_60.aud", aud)
    emit("vector_60.aud_non_default_port", vapid_audience(WEBPUSH_PORT_ENDPOINT))
    emit("vector_60.jwt_claims", claims.decode())
    emit("vector_60.jwt_signing_input", signing_input.decode("ascii"))
    emit_hex("vector_60.jwt_digest", digest)
    emit_hex("vector_60.jwt_signature", signature)
    emit("vector_60.jwt", jwt)
    emit("vector_60.vapid_k", k)
    emit("vector_60.authorization", f"vapid t={jwt}, k={k}")


def challenge_verification_id(
    verifier: str,
    subject: str,
    capability_uri: str,
    challenge_id: bytes,
    attempt: int,
    timestamp: int,
) -> tuple[bytes, bytes]:
    """`07-trust-validation-and-capabilities.md` §7.3.4: the preimage and the
    value of `verification_id`."""
    pre = (
        var_field(verifier)
        + var_field(subject)
        + var_field(capability_uri)
        + fixed_field(challenge_id)
        + u32(attempt)
        + u64(timestamp)
    )
    return pre, sha256(pre)


def challenge_verification_preimage(
    verification_id: bytes,
    verifier: str,
    subject: str,
    capability_uri: str,
    definition_digest: bytes,
    suite_digest: bytes,
    challenge_id: bytes,
    attempt: int,
    response_digest: bytes,
    max_retries: int,
    cooldown_secs: int,
    pass_threshold_bps: int,
    min_category_cases: int,
    passed: bool,
    score: int,
    test_count: int,
    pass_count: int,
    challenge_created_at: int,
    challenge_expires_at: int,
    timestamp: int,
    expires_at: int,
    context_id: str,
) -> bytes:
    """§7.3.4's `R_v`: 22 signed fields, none optional."""
    return canonical_preimage(
        "SCP-CHALLENGE-VERIFY-V1:",
        fixed_field(verification_id),
        var_field(verifier),
        var_field(subject),
        var_field(capability_uri),
        fixed_field(definition_digest),
        fixed_field(suite_digest),
        fixed_field(challenge_id),
        u32(attempt),
        fixed_field(response_digest),
        u32(max_retries),
        u32(cooldown_secs),
        u32(pass_threshold_bps),
        u32(min_category_cases),
        u8(1 if passed else 0),
        u32(score),
        u32(test_count),
        u32(pass_count),
        u64(challenge_created_at),
        u64(challenge_expires_at),
        u64(timestamp),
        u64(expires_at),
        var_field(context_id),
    )


def capability_definition_preimage(
    capability_uri: str,
    min_cases_tag: int,
    min_cases: int,
    pass_threshold_bps: int,
    max_retries: int,
    cooldown_secs: int,
    description: str,
) -> bytes:
    """§7.3.4.6's `Def`. The tag is 0 for `Total` and 1 for `PerCategory`."""
    return canonical_preimage(
        "SCP-CAPABILITY-DEFINITION-V1:",
        var_field(capability_uri),
        u8(min_cases_tag),
        u32(min_cases),
        u32(pass_threshold_bps),
        u32(max_retries),
        u32(cooldown_secs),
        var_field(description),
    )


def emit_challenge_vectors() -> None:
    section("§25.31 Trust challenge request, response, record and definition (§7.3.4)")
    # An identifier-scoped URI: a protocol URI with one case is a request a
    # conforming SDK refuses, because `schema-validation/v1` sets a minimum of
    # 20 cases (§7.3.4.3).
    capability_uri = ID_DEFINER + ":capability:schema-validation/v1"
    context_id = "test-context-01"
    created_at, expires_at = 1700000000, 1700086400
    max_retries, cooldown_secs, threshold = 2, 3600, 8000

    # --- Vector 65: the capability definition the fixture URI follows. ---
    pre65 = capability_definition_preimage(
        capability_uri,
        0,
        1,
        threshold,
        max_retries,
        cooldown_secs,
        "Fixture definition for spec 25 vectors 59-62.",
    )
    definition_digest = sha256(pre65)
    emit("vector_65.preimage_len", len(pre65))
    emit_hex("vector_65.preimage", pre65)
    emit_hex("vector_65.definition_digest", definition_digest)

    # --- Vector 61: the challenge request. ---
    challenge_id = bytes(range(1, 33))
    test_input = {"name": "widget", "count": 3}
    expected = {
        "SchemaMatch": {"schema": {"type": "object", "required": ["name", "count"]}}
    }
    input_jcs = jcs(test_input)
    expected_jcs = jcs(expected)
    test_case = (
        var_field("schema-validation-001")
        + var_field(input_jcs)
        + var_field("schema")
        + u32(10000)
    )
    test_cases_field = u32(1) + test_case
    suite_digest = sha256(test_cases_field)
    pre61 = canonical_preimage(
        "SCP-CHALLENGE-REQ-V1:",
        fixed_field(challenge_id),
        var_field(capability_uri),
        fixed_field(definition_digest),
        test_cases_field,
        u64(created_at),
        u64(expires_at),
        u32(max_retries),
        u32(cooldown_secs),
        u32(threshold),
        var_field(context_id),
        var_field(ID_VERIFIER),
        var_field(ID_SUBJECT),
    )
    request_digest = sha256(pre61)
    emit_hex("vector_61.challenge_id", challenge_id)
    emit("vector_61.verifier", ID_VERIFIER)
    emit("vector_61.definer", ID_DEFINER)
    emit("vector_61.capability_uri", capability_uri)
    emit("vector_61.subject", ID_SUBJECT)
    emit("vector_61.input_jcs", input_jcs.decode())
    emit("vector_61.expected_jcs", expected_jcs.decode())
    emit("vector_61.test_case_field_len", len(test_cases_field))
    emit_hex("vector_61.test_case_field", test_cases_field)
    emit_hex("vector_61.suite_digest", suite_digest)
    emit("vector_61.preimage_len", len(pre61))
    emit_hex("vector_61.preimage", pre61)
    emit_hex("vector_61.digest", request_digest)
    # No byte of the request derives from the expected output (§7.3.4).
    assert expected_jcs not in pre61

    # --- Responses: attempt 1 (fails the schema) and Vector 64 (attempt 2). ---
    response_digests = {}
    for label, attempt, output in (
        ("vector_62.response", 1, {"name": "widget"}),
        ("vector_64", 2, {"count": 3, "name": "widget"}),
    ):
        pre = canonical_preimage(
            "SCP-CHALLENGE-RESP-V1:",
            fixed_field(challenge_id),
            fixed_field(request_digest),
            var_field(ID_SUBJECT),
            u32(attempt),
            u32(1),
            var_field("schema-validation-001"),
            var_field(jcs(output)),
        )
        response_digests[attempt] = sha256(pre)
        emit(f"{label}.output_jcs", jcs(output).decode())
        emit(f"{label}.preimage_len", len(pre))
        emit_hex(f"{label}.preimage", pre)
        emit_hex(f"{label}.digest", response_digests[attempt])

    # --- Vectors 62 and 63: the verification records of attempts 1 and 2. ---
    # Vector 63 is graded exactly `cooldown_secs` after Vector 62, the
    # cooldown boundary (§7.3.4 step 3).
    for label, attempt, ts, passed, score, pass_count in (
        ("vector_62", 1, 1700000600, False, 0, 0),
        ("vector_63", 2, 1700000600 + cooldown_secs, True, 10000, 1),
    ):
        record_expires_at = ts + 7776000
        vid_pre, vid = challenge_verification_id(
            ID_VERIFIER, ID_SUBJECT, capability_uri, challenge_id, attempt, ts
        )
        pre = challenge_verification_preimage(
            vid,
            ID_VERIFIER,
            ID_SUBJECT,
            capability_uri,
            definition_digest,
            suite_digest,
            challenge_id,
            attempt,
            response_digests[attempt],
            max_retries,
            cooldown_secs,
            threshold,
            1,
            passed,
            score,
            1,
            pass_count,
            created_at,
            expires_at,
            ts,
            record_expires_at,
            context_id,
        )
        emit(f"{label}.attempt", attempt)
        emit(f"{label}.timestamp", ts)
        emit(f"{label}.expires_at", record_expires_at)
        emit(f"{label}.verification_id_preimage_len", len(vid_pre))
        emit_hex(f"{label}.verification_id_preimage", vid_pre)
        emit_hex(f"{label}.verification_id", vid)
        emit(f"{label}.preimage_len", len(pre))
        emit_hex(f"{label}.preimage", pre)
        emit_hex(f"{label}.digest", sha256(pre))
        assert ABSENT_SENTINEL not in pre, label


# ---------------------------------------------------------------------------
# §25.28 Vector 70: push signing bytes (`09-security-model.md` §9.5.2) and
# push routing ids (§9.18.2), including a tier 3 bridge address's. The bridge
# address's target is Vector 41's identity routing ID, so this emitter runs
# after Vector 41 sets INCEPTION_IDENTIFIER.
# ---------------------------------------------------------------------------

PUSH_TOKEN = bytes.fromhex("0123456789abcdef")
PUSH_TIMESTAMP = 1_700_000_000
PUSH_DEREGISTER_TIMESTAMP = 1_700_000_300
PUSH_RELAYS = ("wss://relay.example", "wss://relay.example/scp/v1")
PUSH_PLATFORM_APNS = 0x01
PUSH_PLATFORM_FCM = 0x02
PUSH_ROUTING_PREFIX = b"scp-push-registration"
PUSH_BRIDGE_ROUTING_PREFIX = b"scp-push-bridge:"
# The bridge node's URL of Vector 70c's `NodeAddress` (§9.5.2 **NodeAddress**).
PUSH_BRIDGE_URL = "wss://bridge.example.com/scp/v1"
# §9.5.1's absent value for the fixed-length `bridge_target`, bare.
PUSH_ABSENT_BRIDGE_TARGET = sha256(b"\x00")


def push_vector_bridge_target(identifier: bytes) -> bytes:
    """Vector 70c's `bridge_target`: the identity routing ID of
    `10-infrastructure-and-self-hosting.md` §10.12.4.1,
    SHA-256("scp:did:" || identifier) over Vector 41's 32 raw identifier bytes.

    It reads the identifier as an argument, never at import, because
    INCEPTION_IDENTIFIER is empty until Vector 41's emitter runs."""
    assert len(identifier) == 32, (
        f"vector_70: the bridge_target hashes Vector 41's 32-byte identifier, got {len(identifier)} bytes"
    )
    target = sha256(b"scp:did:" + identifier)
    assert target != PUSH_ABSENT_BRIDGE_TARGET, (
        "vector_70: a present bridge_target must differ from the absent sentinel"
    )
    return target


def push_bridge_target(bridge_target: bytes | None) -> bytes:
    """§9.5.2 `bridge_target`: 32 bare bytes, the target or SHA-256(0x00)."""
    if bridge_target is None:
        return PUSH_ABSENT_BRIDGE_TARGET
    assert len(bridge_target) == 32, len(bridge_target)
    assert bridge_target != PUSH_ABSENT_BRIDGE_TARGET
    return bridge_target


def push_register_bytes(relay_url: str, bridge_target: bytes | None = None) -> bytes:
    """§9.5.2 `PushRegistration`: registrant, platform, token, routing ids,
    timestamp, relay URL, bridge target."""
    assert len(ID_SENDER) == 56
    routing_ids = [
        sha256(b"SCP test vector push routing id 1"),
        sha256(b"SCP test vector push routing id 2"),
    ]
    return canonical_preimage(
        "SCP-PUSH-REGISTER-V1:",
        var_field(ID_SENDER),
        u8(PUSH_PLATFORM_APNS),
        var_field(PUSH_TOKEN),
        u32(len(routing_ids)),
        *routing_ids,
        u64(PUSH_TIMESTAMP),
        var_field(relay_url),
        push_bridge_target(bridge_target),
    )


def push_deregister_bytes(relay_url: str, bridge_target: bytes | None = None) -> bytes:
    """§9.5.2 `PushDeregistration`: registrant, platform, token, timestamp,
    relay URL, bridge target."""
    return canonical_preimage(
        "SCP-PUSH-DEREGISTER-V1:",
        var_field(ID_SENDER),
        u8(PUSH_PLATFORM_FCM),
        var_field(PUSH_TOKEN),
        u64(PUSH_DEREGISTER_TIMESTAMP),
        var_field(relay_url),
        push_bridge_target(bridge_target),
    )


def emit_push_signing_bytes() -> None:
    section("§25.28 Vector 70 push signing bytes and push routing ids")
    for tag, relay in zip(("a", "b"), PUSH_RELAYS, strict=True):
        register = push_register_bytes(relay)
        deregister = push_deregister_bytes(relay)
        emit("push.relay_" + tag, relay)
        emit_hex("push.register_" + tag, register)
        emit_hex("push.deregister_" + tag, deregister)
        emit_hex("push.routing_id_" + tag, sha256(PUSH_ROUTING_PREFIX + relay.encode()))
    assert len(push_register_bytes(PUSH_RELAYS[0])) == 225
    assert len(push_deregister_bytes(PUSH_RELAYS[0])) == 159
    assert push_register_bytes(PUSH_RELAYS[0])[-32:] == PUSH_ABSENT_BRIDGE_TARGET

    # Vector 70c, the tier 3 bridge address.
    bridge_url = PUSH_BRIDGE_URL
    target = push_vector_bridge_target(INCEPTION_IDENTIFIER)
    emit("push.bridge_url", bridge_url)
    emit_hex("push.bridge_target", target)
    register = push_register_bytes(bridge_url, target)
    deregister = push_deregister_bytes(bridge_url, target)
    emit_hex("push.register_bridge", register)
    emit_hex("push.deregister_bridge", deregister)
    assert register[-32:] == target and deregister[-32:] == target
    assert register[:-32] == push_register_bytes(bridge_url)[:-32]
    tier3_preimage = PUSH_BRIDGE_ROUTING_PREFIX + bridge_url.encode() + target
    assert len(tier3_preimage) == 79, len(tier3_preimage)
    tier3 = sha256(tier3_preimage)
    direct = sha256(PUSH_ROUTING_PREFIX + bridge_url.encode())
    emit("push.tier3_preimage_len", len(tier3_preimage))
    emit_hex("push.tier3_preimage", tier3_preimage)
    emit_hex("push.tier3_routing_id", tier3)
    emit_hex("push.bridge_relay_routing_id", direct)
    assert tier3 != direct
    # The two prefixes differ at their tenth byte ("b" in "scp-push-bridge:"
    # against "r" in "scp-push-registration"), so the two hash inputs differ
    # whatever URL and target follow. A tier 3 ID therefore never equals the
    # "scp-push-registration" ID of the bridge URL extended by the target.
    assert PUSH_BRIDGE_ROUTING_PREFIX[9:10] == b"b" and PUSH_ROUTING_PREFIX[9:10] == b"r"
    assert tier3 != sha256(PUSH_ROUTING_PREFIX + bridge_url.encode() + target)


# ---------------------------------------------------------------------------
# §25.32 participation signer vectors 66-67
# (`07-trust-validation-and-capabilities.md` §7.3.2.1)
#
# Vector 66 derives the participation signing keypair from a seed and a
# context id. Vector 67 seals that seed with RFC 9180 HPKE base mode,
# DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM, to the reference
# key, with the secondary scalar fixed as the ephemeral key so the bytes
# reproduce. The AAD is empty, which is what `aes128_gcm_encrypt` computes.
# ---------------------------------------------------------------------------

PARTICIPATION_SEED = bytes(range(32))
PARTICIPATION_CONTEXT_ID = b"context-alpha"
PARTICIPATION_SIGNER_SALT_LABEL = b"SCP-PARTICIPATION-SIGNER-V1"
PARTICIPATION_SIGNER_INFO_PREFIX = b"scp-participation-signer:"
PARTICIPATION_SEED_WRAP_INFO_PREFIX = b"scp-participation-seed-wrap:"
HPKE_SUITE_KEM = b"KEM" + u16(0x0010)
HPKE_SUITE = b"HPKE" + u16(0x0010) + u16(0x0001) + u16(0x0001)


def hpke_labeled_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hkdf_extract(salt, b"HPKE-v1" + suite + label + ikm)


def hpke_labeled_expand(
    suite: bytes, prk: bytes, label: bytes, info: bytes, length: int
) -> bytes:
    return hkdf_expand(prk, u16(length) + b"HPKE-v1" + suite + label + info, length)


def participation_signer(
    seed: bytes, context_id: bytes
) -> tuple[bytes, bytes, KeyPair]:
    salt = sha256(PARTICIPATION_SIGNER_SALT_LABEL)
    prk = hkdf_extract(salt, seed)
    okm = hkdf_expand(prk, PARTICIPATION_SIGNER_INFO_PREFIX + context_id, 48)
    scalar = (int.from_bytes(okm, "big") % (N - 1)) + 1
    return prk, okm, KeyPair(scalar, "participation signer")


def emit_participation_seed() -> None:
    section("§25.32 Participation signer derivation and seed wrap")
    salt = sha256(PARTICIPATION_SIGNER_SALT_LABEL)
    info = PARTICIPATION_SIGNER_INFO_PREFIX + PARTICIPATION_CONTEXT_ID
    prk, okm, signer = participation_signer(
        PARTICIPATION_SEED, PARTICIPATION_CONTEXT_ID
    )
    assert len(info) == 38
    emit_hex("vector_66.seed", PARTICIPATION_SEED)
    emit_hex("vector_66.salt", salt)
    emit_hex("vector_66.info", info)
    emit_hex("vector_66.prk", prk)
    emit_hex("vector_66.okm", okm)
    emit_hex("vector_66.scalar", signer.private_bytes)
    emit_hex("vector_66.signer_public_key_compressed", signer.compressed)
    emit_hex("vector_66.signer_public_key_uncompressed", signer.uncompressed)

    wrap_info = PARTICIPATION_SEED_WRAP_INFO_PREFIX + PARTICIPATION_CONTEXT_ID
    assert len(wrap_info) == 41
    enc = REF_KEY_2.uncompressed
    dh = ecdh_p256(REF_KEY_2.d, REF_KEY_1.point)
    assert dh == ecdh_p256(REF_KEY_1.d, REF_KEY_2.point)
    eae_prk = hpke_labeled_extract(HPKE_SUITE_KEM, b"", b"eae_prk", dh)
    shared_secret = hpke_labeled_expand(
        HPKE_SUITE_KEM, eae_prk, b"shared_secret", enc + REF_KEY_1.uncompressed, 32
    )
    psk_id_hash = hpke_labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"")
    info_hash = hpke_labeled_extract(HPKE_SUITE, b"", b"info_hash", wrap_info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = hpke_labeled_extract(HPKE_SUITE, shared_secret, b"secret", b"")
    key = hpke_labeled_expand(HPKE_SUITE, secret, b"key", context, 16)
    base_nonce = hpke_labeled_expand(HPKE_SUITE, secret, b"base_nonce", context, 12)
    ciphertext = aes128_gcm_encrypt(key, base_nonce, PARTICIPATION_SEED)
    assert len(ciphertext) == 48
    emit_hex("vector_67.recipient_public_key", REF_KEY_1.uncompressed)
    emit_hex("vector_67.ephemeral_scalar", REF_KEY_2.private_bytes)
    emit_hex("vector_67.info", wrap_info)
    emit_hex("vector_67.dh", dh)
    emit_hex("vector_67.enc", enc)
    emit_hex("vector_67.shared_secret", shared_secret)
    emit_hex("vector_67.key", key)
    emit_hex("vector_67.base_nonce", base_nonce)
    emit_hex("vector_67.ciphertext", ciphertext)


# ---------------------------------------------------------------------------
# §25.23 Vector 80: key positions, `KeyHistoryAdvance` bodies and
# `KeyPositionRecorded` (`09-security-model.md` §9.7.1, §9.10.12;
# `05-contexts.md` §5.13.3 "Key positions";
# `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).
#
# The two branch events of the Contested position are §25.29's Vector 53
# (`CommitmentRollover`) and Vector 54 (`RootRecovery{CoSigns}`), both at
# sequence 1 after Vector 41's inception, which is the shared fork point.
# ---------------------------------------------------------------------------

KEY_EVENT_FRAME_VERSION = 0x02
KEY_POSITION_NAMES = ("contested", "linear", "unheld")


def key_event_frame(identifier: bytes, events: list[tuple[int, bytes, bytes]]) -> bytes:
    """§9.10.12: version 2, the 32-byte identifier, then `value`: first and last
    sequence, the event count, and each event as BE32(len(preimage)) || preimage
    || its indexed signature field."""
    assert len(identifier) == 32 and events
    value = (
        u64(events[0][0])
        + u64(events[-1][0])
        + u32(len(events))
        + b"".join(var_field(pre) + sigs for _, pre, sigs in events)
    )
    return u8(KEY_EVENT_FRAME_VERSION) + identifier + value


def key_history_advance(frame: bytes) -> bytes:
    """§9.7.1: one length-prefixed field (§9.5.1), `frame`, a non-empty
    key-event frame."""
    assert frame
    return var_field(frame)


def position_element(
    identifier: str,
    heads: list[tuple[int, bytes]],
    contested_since: int | None = None,
    presented: tuple[tuple[int, bytes], ...] = (),
    pending_since: int | None = None,
    staged_by: str | None = None,
    recovered_at: tuple[int, int, bytes] | None = None,
    reseat: tuple[int, int, bool, int | None] | None = None,
) -> list:
    """`05-contexts.md` §5.13.3 "Key positions": one element of `positions`,
    `[identifier, heads, contested_since, presented, pending_since, staged_by,
    recovered_at, reseat]`."""
    assert (len(heads) > 1) == (contested_since is not None)
    assert (pending_since is None) == (staged_by is None)

    def pairs(items) -> list:
        ordered = sorted(items, key=lambda pair: pair[1])
        return [[seq, digest.hex()] for seq, digest in ordered]

    return [
        identifier,
        pairs(heads),
        contested_since,
        pairs(presented),
        pending_since,
        staged_by,
        None
        if recovered_at is None
        else [recovered_at[0], recovered_at[1], recovered_at[2].hex()],
        None if reseat is None else list(reseat),
    ]


def key_positions_hash(positions: list[list]) -> bytes:
    """`05-contexts.md` §5.13.3: SHA-256 of the RFC 8785 form of `positions`,
    in ascending order of the identifier text form's UTF-8 bytes."""
    ordered = sorted(positions, key=lambda element: element[0].encode())
    return sha256(jcs(ordered))


def mp_opt_uint(value: int | None) -> bytes:
    return mp_none() if value is None else mp_uint(value)


def key_position_recorded_payload(element: list) -> bytes:
    """The leaf payload: the positional `rmp_serde` array of
    `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6, `[identifier,
    heads, contested_since, presented, pending_since, staged_by]`, every
    identifier in text form, each `[seq, event_digest]` pair a two-item array
    whose digest is a 32-byte bin."""

    def pairs(items: list) -> bytes:
        return mp_array(
            [mp_array([mp_uint(seq), mp_bin(bytes.fromhex(d))]) for seq, d in items]
        )

    identifier, heads, contested, presented, pending, staged = element[:6]
    return mp_array(
        [
            mp_str(identifier),
            pairs(heads),
            mp_opt_uint(contested),
            pairs(presented),
            mp_opt_uint(pending),
            mp_none() if staged is None else mp_str(staged),
        ]
    )


def fixture_digest(label: str) -> bytes:
    return sha256(f"SCP test vector {label}".encode())


# `09-security-model.md` §9.18.17 and `07-trust-validation-and-capabilities.md`
# §7.3.1.1 "Body" item 3.
MAX_RETAINED_SUFFIXES = 8
MAX_KEY_ADVANCES_PER_COMMIT = 13
MAX_GOVERNANCE_LEAF_BYTES = 15_616
U64_MAX = 2**64 - 1


def emit_largest_key_position_recorded(payloads: list[bytes]) -> None:
    """The largest `KeyPositionRecorded` payload §9.7.1's six items allow, the
    largest leaf that carries it, and the leaves arrays of 13 and 14 such
    leaves, each measured from its bytes. Every item takes its widest form:
    `MAX_RETAINED_SUFFIXES` heads and `presented` tips, each `seq` and each
    optional integer a 9-byte `u64`, and `staged_by` present. The leaf is the
    nine-element V2 leaf of `07-trust-validation-and-capabilities.md` §7.3.1.1
    "The leaf bound" with its widest values: a committer identifier as
    `actor_did`, 9-byte `timestamp` and `sequence`, a `prev_hash` whose 32
    integers each take 2 bytes, and `signing_key_id` `"#active"`."""
    pairs = [
        (U64_MAX, fixture_digest(f"key position largest {kind} {index}"))
        for kind in ("head", "tip")
        for index in range(MAX_RETAINED_SUFFIXES)
    ]
    largest = position_element(
        fixture_identifier("key position largest"),
        pairs[:MAX_RETAINED_SUFFIXES],
        contested_since=U64_MAX,
        presented=tuple(pairs[MAX_RETAINED_SUFFIXES:]),
        pending_since=U64_MAX,
        staged_by=fixture_identifier("key position largest stager"),
    )
    payload = key_position_recorded_payload(largest)
    assert all(len(other) < len(payload) for other in payloads)
    leaf = mp_array(
        [
            mp_str("KeyPositionRecorded"),
            mp_str(fixture_identifier("key position largest committer")),
            mp_uint(U64_MAX),
            mp_uint(U64_MAX),
            mp_array([mp_bin(payload)]),
            mp_byte_array(b"\xff" * 32),
            mp_bin(bytes(64)),
            mp_str("#active"),
            mp_bin(bytes(32)),
        ]
    )

    def leaves_array(count: int) -> bytes:
        return mp_array([mp_bin(leaf)] * count)

    fits = leaves_array(MAX_KEY_ADVANCES_PER_COMMIT)
    over = leaves_array(MAX_KEY_ADVANCES_PER_COMMIT + 1)
    # `MAX_KEY_ADVANCES_PER_COMMIT` is the largest count whose leaves array
    # fits `MAX_GOVERNANCE_LEAF_BYTES` (§9.18.17).
    assert len(fits) <= MAX_GOVERNANCE_LEAF_BYTES < len(over)
    emit("vector_80.largest_payload_len", len(payload))
    emit_hex("vector_80.largest_payload_sha256", sha256(payload))
    emit("vector_80.largest_leaf_len", len(leaf))
    emit_hex("vector_80.largest_leaf_sha256", sha256(leaf))
    emit("vector_80.largest_leaves_13_len", len(fits))
    emit("vector_80.largest_leaves_14_len", len(over))


def emit_key_positions() -> dict:
    section("§25.23 Vector 80 key positions, KeyHistoryAdvance bodies, KeyPositionRecorded")
    identifier = INCEPTION_IDENTIFIER
    identifier_text = scp_text_form(identifier)
    fork_point = INCEPTION_DIGEST

    # --- Vector 80: the two branch events and their frames. ---
    pre53 = rollover_preimage(identifier, fork_point)
    d53 = sha256(pre53)
    sigs53 = [
        sign_group(REF_KEY_3, d53, "vector_80.rollover.reveal"),
        sign_group(REF_KEY_1, d53, "vector_80.rollover.standing_root"),
    ]
    pre54 = recovery_preimage(
        identifier,
        fork_point,
        STANDING_ROOT_COSIGNS,
        COSIGNS_ROOT_KEY,
        COSIGNS_ACTIVE_KEY,
        COSIGNS_NEXT_KEY,
    )
    d54 = sha256(pre54)
    sigs54 = [
        sign_group(REF_KEY_3, d54, "vector_80.recovery.reveal"),
        sign_group(COSIGNS_ROOT_KEY, d54, "vector_80.recovery.installed_root"),
        sign_group(REF_KEY_1, d54, "vector_80.recovery.standing_root"),
    ]
    # R6 ties the two branches: each first event after the fork point carries a
    # root signature under the root standing there, so both rank 1 and the
    # position holds both heads.
    assert rank_first_reveal(d53, sigs53, 1) == 1
    assert rank_first_reveal(d54, sigs54, 2) == 1
    frame53 = key_event_frame(identifier, [(1, pre53, b"".join(sigs53))])
    frame54 = key_event_frame(identifier, [(1, pre54, b"".join(sigs54))])
    emit("vector_80.identifier_text", identifier_text)
    emit_hex("vector_80.fork_point_digest", fork_point)
    emit_hex("vector_80.branch_rollover_digest", d53)
    emit_hex("vector_80.branch_recovery_digest", d54)
    emit("vector_80.frame_rollover_len", len(frame53))
    emit_hex("vector_80.frame_rollover", frame53)
    emit("vector_80.frame_recovery_len", len(frame54))
    emit_hex("vector_80.frame_recovery", frame54)

    # A KeyHistoryAdvance: its one field, the frame.
    body_frame = key_history_advance(frame53)
    assert body_frame == u32(len(frame53)) + frame53
    emit("vector_80.advance_len", len(body_frame))
    emit_hex("vector_80.advance_sha256", sha256(body_frame))

    # key_positions_hash over three positions. The Contested position held the
    # recovery's triple from epoch 5, when it was Linear; the contest recorded
    # at epoch 12 left it unchanged.
    contested = position_element(
        identifier_text,
        [(1, d53), (1, d54)],
        contested_since=12,
        recovered_at=(5, 1, d54),
    )
    linear = position_element(
        fixture_identifier("key position linear"),
        [(2, fixture_digest("key position linear head"))],
        recovered_at=(9, 1, fixture_digest("key position linear recovery")),
    )
    unheld = position_element(
        fixture_identifier("key position unheld"),
        [(4, fixture_digest("key position unheld head"))],
        presented=(
            (7, fixture_digest("key position unheld tip b")),
            (6, fixture_digest("key position unheld tip a")),
        ),
        pending_since=10,
        staged_by=ID_CAROL,
    )
    positions = [contested, linear, unheld]
    for name, element in zip(KEY_POSITION_NAMES, positions):
        emit(f"vector_80.position_{name}", jcs(element).decode())
    emit(
        "vector_80.position_order",
        ",".join(
            name
            for name, element in sorted(
                zip(KEY_POSITION_NAMES, positions), key=lambda p: p[1][0].encode()
            )
        ),
    )
    emit_hex("vector_80.key_positions_hash", key_positions_hash(positions))

    # The Linear position with a non-null `reseat` whose `request_seq` (7),
    # `count` (2) and `leaf_index` (5) differ, so an implementation that
    # writes the four fields in any order other than [request_seq, count,
    # open, leaf_index] gives another hash; then the same position with
    # `leaf_index` null, as a Remove of the re-seated leaf leaves it.
    for name, leaf_index in (("reseated", 5), ("reseated_unplaced", None)):
        reseated = position_element(
            fixture_identifier("key position linear"),
            [(2, fixture_digest("key position linear head"))],
            recovered_at=(9, 1, fixture_digest("key position linear recovery")),
            reseat=(7, 2, True, leaf_index),
        )
        emit(f"vector_80.position_linear_{name}", jcs(reseated).decode())
        emit_hex(
            f"vector_80.key_positions_hash_{name}",
            key_positions_hash([contested, reseated, unheld]),
        )

    leaf = key_position_recorded_payload(unheld)
    emit("vector_80.leaf_unheld_len", len(leaf))
    emit_hex("vector_80.leaf_unheld", leaf)

    # The payload of the Contested position: two heads at `seq` 1, d2 before
    # d1 in ascending digest order, and `contested_since` 12.
    contested_payload = key_position_recorded_payload(contested)
    emit("vector_80.leaf_contested_len", len(contested_payload))
    emit_hex("vector_80.leaf_contested", contested_payload)

    # Two heads at different `seq` whose digest order is not their `seq`
    # order, so an encoder that sorts `heads` by `seq` writes other bytes.
    uneven_heads = [
        (3, fixture_digest("key position uneven head a")),
        (5, fixture_digest("key position uneven head b")),
    ]
    by_digest = sorted(uneven_heads, key=lambda pair: pair[1])
    assert by_digest != sorted(uneven_heads, key=lambda pair: pair[0])
    uneven = position_element(
        fixture_identifier("key position uneven"), uneven_heads, contested_since=14
    )
    uneven_payload = key_position_recorded_payload(uneven)
    emit("vector_80.leaf_uneven_len", len(uneven_payload))
    emit_hex("vector_80.leaf_uneven", uneven_payload)

    emit_largest_key_position_recorded([leaf, contested_payload, uneven_payload])

    # A hash fixture: the identity Linear at the rollover head with no
    # `recovered_at` and no `contested_since`, which checks how those two
    # nulls hash. No advance reaches it from the contested position: d1 and
    # d2 tie at rank 1, which R7 makes terminal.
    resolved = position_element(identifier_text, [(1, d53)])
    emit("vector_80.position_contested_resolved", jcs(resolved).decode())
    emit_hex(
        "vector_80.key_positions_hash_resolved",
        key_positions_hash([resolved, linear, unheld]),
    )
    return {
        "identifier_text": identifier_text,
        "branches": sorted([(d53, frame53), (d54, frame54)]),
    }


# ---------------------------------------------------------------------------
# §25.39 Vector 150: a join bundle's `contested_branches` (`05-contexts.md`
# §5.12.3.1): Vector 80's Contested position, whose two branches are one frame
# each from the fork point at Vector 41's inception.
# ---------------------------------------------------------------------------


def contested_branches(positions: list[tuple[str, list[list[bytes]]]]) -> bytes:
    """For each Contested position, in the order `positions` lists them,
    BE32(len(identifier)) || identifier, BE32(b), and each branch as BE32(f)
    and f length-prefixed key-event frames; empty when none is Contested."""
    out = b""
    for identifier_text, branches in positions:
        assert branches and all(branches)
        out += var_field(identifier_text) + u32(len(branches))
        for frames in branches:
            out += u32(len(frames)) + b"".join(var_field(frame) for frame in frames)
    return out


def emit_contested_branches(key_positions: dict) -> None:
    section("§25.39 Vector 150 Contested branch frames")
    branches = [[frame] for _, frame in key_positions["branches"]]
    field = contested_branches([(key_positions["identifier_text"], branches)])
    assert contested_branches([]) == b""
    for index, (digest, _) in enumerate(key_positions["branches"]):
        emit_hex(f"vector_150.branch_{index}_head", digest)
    emit("vector_150.contested_branches_len", len(field))
    emit_hex("vector_150.contested_branches", field)
    emit_hex("vector_150.contested_branches_sha256", sha256(field))


# --- §25.34 Vector 83: the custody-reachability probe ---
#
# 09-security-model.md §9.7.4.1 item 5, step d: the raw arm signs
# SHA-256("SCP-CUSTODY-PROBE-V1:" || nonce), and the assertion arm's WebAuthn
# challenge is the 53 bytes "SCP-CUSTODY-PROBE-V1:" || nonce, unhashed.
CUSTODY_PROBE_SEPARATOR = b"SCP-CUSTODY-PROBE-V1:"


def emit_custody_probe() -> None:
    section("§25.34 Vector 83 custody-reachability probe")
    assert len(CUSTODY_PROBE_SEPARATOR) == 21, "vector_83: separator length"
    for separator in (KEL_EVENT_SEPARATOR, WEBAUTHN_CHALLENGE_PREFIX):
        assert not CUSTODY_PROBE_SEPARATOR.startswith(separator), separator
        assert not separator.startswith(CUSTODY_PROBE_SEPARATOR), separator
    for label, nonce in (
        ("vector_83a", bytes(range(32))),
        ("vector_83b", bytes([0x5A]) * 32),
    ):
        challenge = CUSTODY_PROBE_SEPARATOR + nonce
        assert len(challenge) == 53, f"{label}: challenge length"
        emit_hex(f"{label}.nonce", nonce)
        emit_hex(f"{label}.assertion_challenge", challenge)
        emit_hex(f"{label}.raw_digest", sha256(challenge))
    # §25.2's reference key signs Vector 83a's raw digest.
    digest = sha256(CUSTODY_PROBE_SEPARATOR + bytes(range(32)))
    emit_hex("vector_83a.signature", sign_group(REF_KEY_1, digest, "vector_83a"))


# --- §25.35 Vectors 84-88: device attestation (`09-security-model.md` §9.3.1) ---
#
# Vector 84 is the binding digest D and the tag T, Vector 85 the assertion
# digest A, Vector 86 the policy digest P, Vector 87 the Play Integrity verdict
# preimage, its digest, a low-s signature and the 176-byte verdict, and Vector
# 88 the SHA-256 fingerprint of Apple's App Attestation Root CA certificate.
# Each preimage is built here from §9.3.1's byte layout with this file's own
# SHA-256 and ECDSA, and shares no code with the Rust reader.
DEVICE_ATTESTATION_SEPARATOR = b"SCP-DEVICE-ATTESTATION-V1:"
DEVICE_ATTESTATION_TAG_SEPARATOR = b"SCP-DEVICE-ATTESTATION-TAG-V1:"
DEVICE_ASSERTION_SEPARATOR = b"SCP-DEVICE-ASSERTION-V1:"
DEVICE_ATTESTATION_POLICY_SEPARATOR = b"SCP-DEVICE-ATTESTATION-POLICY-V1:"
PLAY_INTEGRITY_VERDICT_SEPARATOR = b"SCP-PLAY-INTEGRITY-VERDICT-V1:"
APPLE_APP_ATTESTATION_ROOT_PEM = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "apple-app-attestation-root-ca.pem"
)
# DER of the secp384r1 OID (1.3.132.0.34) and of ecdsa-with-SHA384
# (1.2.840.10045.4.3.3), the curve of the root's key and the algorithm of its
# self-signature.
DER_OID_SECP384R1 = bytes.fromhex("06052b81040022")
DER_OID_ECDSA_WITH_SHA384 = bytes.fromhex("06082a8648ce3d040303")


def device_digest_preimage(
    separator: bytes, identifier_text: str, context_id: str, challenge: bytes
) -> bytes:
    """§9.3.1 D and T: separator, BE32(56) || text form, BE32(n) || context id, challenge."""
    assert len(identifier_text) == 56 and len(challenge) == 32
    return separator + var_field(identifier_text) + var_field(context_id) + challenge


def pem_certificate_der(path: str) -> bytes:
    """Returns the DER between the BEGIN and END lines, ignoring the text before them."""
    with open(path, encoding="ascii") as handle:
        lines = handle.read().splitlines()
    begin = lines.index("-----BEGIN CERTIFICATE-----")
    end = lines.index("-----END CERTIFICATE-----")
    return base64.b64decode("".join(lines[begin + 1 : end]), validate=True)


def emit_device_attestation() -> None:
    section("§25.35 Vectors 84-88 device attestation")
    subject_text = ID_SUBJECT
    subject_raw = sha256(b"SCP test vector identifier subject")
    assert scp_text_form(subject_raw) == subject_text, "vector_84: subject"
    verifier_raw = sha256(b"SCP test vector identifier verifier")
    assert scp_text_form(verifier_raw) == ID_VERIFIER, "vector_87: verifier"
    context_id = "ctx-1"
    challenge = bytes(range(0x20, 0x40))

    d_preimage = device_digest_preimage(
        DEVICE_ATTESTATION_SEPARATOR, subject_text, context_id, challenge
    )
    assert len(DEVICE_ATTESTATION_SEPARATOR) == 26
    assert len(d_preimage) == 122 + len(context_id.encode()), "vector_84: D length"
    t_preimage = device_digest_preimage(
        DEVICE_ATTESTATION_TAG_SEPARATOR, subject_text, context_id, challenge
    )
    assert len(DEVICE_ATTESTATION_TAG_SEPARATOR) == 30
    assert len(t_preimage) == 126 + len(context_id.encode()), "vector_84: T length"
    binding_digest = sha256(d_preimage)
    tag = sha256(t_preimage)
    emit_hex("vector_84.challenge", challenge)
    emit_hex("vector_84.binding_preimage", d_preimage)
    emit_hex("vector_84.binding_digest", binding_digest)
    emit_hex("vector_84.tag_preimage", t_preimage)
    emit_hex("vector_84.tag", tag)
    emit("vector_84.tag_base64url", base64.urlsafe_b64encode(tag).decode().rstrip("="))

    request = b"SCP test vector assertion request"
    a_preimage = DEVICE_ASSERTION_SEPARATOR + var_field(request)
    assert len(DEVICE_ASSERTION_SEPARATOR) == 24
    emit_hex("vector_85.request", request)
    emit_hex("vector_85.assertion_preimage", a_preimage)
    emit_hex("vector_85.assertion_digest", sha256(a_preimage))

    signing_cert = sha256(b"SCP test vector signing certificate")
    package_name = "com.example.scp"
    policy_preimage = (
        DEVICE_ATTESTATION_POLICY_SEPARATOR
        + challenge
        + u64(2_592_000)
        # accepted_app_ids: one AcceptedAppId, platform Ios (0x00), one version
        + u32(1)
        + var_field("ABCDE12345.com.example.scp")
        + u8(0x00)
        + u32(1)
        + var_field("1.0")
        # accepted_validation_categories: one category, 4
        + u32(1)
        + u32(4)
        # require_validation_category: true
        + u8(0x01)
        # accepted_android_packages: one AcceptedAndroidPackage
        + u32(1)
        + var_field(package_name)
        + signing_cert
        + verifier_raw
    )
    assert len(DEVICE_ATTESTATION_POLICY_SEPARATOR) == 33
    emit_hex("vector_86.signing_cert_sha256", signing_cert)
    emit_hex("vector_86.policy_preimage", policy_preimage)
    emit_hex("vector_86.policy_digest", sha256(policy_preimage))

    token = b"SCP test vector integrity token"
    package_hash = sha256(package_name.encode())
    token_issued_at = 1_767_225_600
    checked_at = token_issued_at + 60
    verdict_preimage = (
        PLAY_INTEGRITY_VERDICT_SEPARATOR
        + verifier_raw
        + subject_raw
        + binding_digest
        + sha256(token)
        + package_hash
        + signing_cert
        + u64(token_issued_at)
        + u64(checked_at)
    )
    assert len(PLAY_INTEGRITY_VERDICT_SEPARATOR) == 30
    assert len(verdict_preimage) == 238, "vector_87: preimage length"
    verdict_digest = sha256(verdict_preimage)
    # sign_group asserts the signature verifies and that s <= n/2.
    signature = sign_group(REF_KEY_1, verdict_digest, "vector_87")
    verdict = (
        verifier_raw
        + package_hash
        + signing_cert
        + u64(token_issued_at)
        + u64(checked_at)
        + signature
    )
    assert len(verdict) == 176, "vector_87: verdict length"
    emit_hex("vector_87.token_sha256", sha256(token))
    emit_hex("vector_87.package_hash", package_hash)
    emit_hex("vector_87.verdict_preimage", verdict_preimage)
    emit_hex("vector_87.verdict_digest", verdict_digest)
    emit_hex("vector_87.signature", signature)
    emit_hex("vector_87.verdict", verdict)

    root_der = pem_certificate_der(APPLE_APP_ATTESTATION_ROOT_PEM)
    assert root_der.count(DER_OID_SECP384R1) == 1, "vector_88: root key not P-384"
    assert DER_OID_ECDSA_WITH_SHA384 in root_der, "vector_88: root algorithm"
    emit("vector_88.root_der_length", len(root_der))
    emit_hex("vector_88.root_sha256", sha256(root_der))


# ---------------------------------------------------------------------------
# §25.37 Vectors 101-110: the Commits a context leaf authors
# (`05-contexts.md` §5.13.3, §5.16.4 to §5.16.7; `07-trust-validation-and-
# capabilities.md` §7.3.1.1; `09-security-model.md` §9.5.2, §9.9.3).
#
# Every identifier is a §25.9 fixture identifier and every other 32-byte input
# is a `fixture_digest`, except where a value is computed from another vector.
# A leaf a context leaf's Commit carries is the 9-element `rmp_serde(Event)` of
# §7.3.1.1 "The leaf bound", with `signing_key_id` "#ctx", 64 zero bytes as
# `signature` and 32 zero bytes as `key_state_head`.
# ---------------------------------------------------------------------------

CTX_ADMIN = fixture_identifier("genesis operator admin")
CTX_MEMBER = fixture_identifier("genesis operator member")
CTX_CLAIMANT = fixture_identifier("operator claimant")


def identifier_bytes(text: str) -> bytes:
    raw = text.removeprefix("scp:").upper()
    return base64.b32decode(raw + "=" * (-len(raw) % 8))


def ctx_event_bytes(
    variant: str, actor_did: str, timestamp: int, sequence: int, payload: bytes, prev: bytes
) -> bytes:
    return mp_array(
        [
            mp_str(variant),
            mp_str(actor_did),
            mp_uint(timestamp),
            mp_uint(sequence),
            mp_array([mp_bin(payload)]),
            mp_byte_array(prev),
            mp_bin(bytes(64)),
            mp_str("#ctx"),
            mp_bin(bytes(32)),
        ]
    )


def record_sig(record_digest: bytes, operator: bytes, host: KeyPair, head: bytes) -> bytes:
    signer_digest = sha256(
        b"SCP-CONTEXT-RECORD-SIG-V1:", record_digest, operator, host.compressed, head
    )
    signature = ecdsa_sign(host.d, signer_digest)
    assert ecdsa_verify(host.point, signer_digest, signature)
    out = operator + host.compressed + head + signature
    assert len(out) == 161
    return out


def governance_epoch_run(actors: list[str | None]) -> list[tuple[int, str | None]]:
    """`05-contexts.md` §5.13.3 "Governance epoch": a Commit whose acting
    identity differs from `governance_actor` adds one and records it; a Commit
    with no acting identity (None) changes neither field."""
    epoch, actor, out = 0, None, []
    for acting in actors:
        if acting is not None and acting != actor:
            epoch, actor = epoch + 1, acting
        out.append((epoch, actor))
    return out


def context_update_run(items: list[str]) -> list[tuple[str, str, int]]:
    """`05-contexts.md` §5.13.3 "Context update run": "K5" is an Update of the
    context leaf alone, "move" a move record, "commit" any other Commit."""
    run, record_since, out = 0, False, []
    for item in items:
        if item == "move":
            record_since = True
            out.append((item, "appended", run))
            continue
        if item == "K5":
            if run == 1 and not record_since:
                out.append((item, "rejected", run))
                continue
            run, record_since = 1, False
        else:
            run, record_since = 0, False
        out.append((item, "accepted", run))
    return out


GENESIS_OUTLET_CREATED_AT = 1_700_000_000


def outlet_header(outlet_id: str, name: str, signature: bytes) -> bytes:
    """An `OutletRegistrationHeader` (`05-contexts.md` §5.4.1) of the admin
    operator's with `outlet_id`, `name` and `signature`; every other element
    is the genesis outlet's."""
    admin_text = scp_text_form(identifier_bytes(CTX_ADMIN))
    empty_array_hash = sha256(b"\x90")
    return mp_array(
        [
            mp_str(outlet_id),
            mp_uint(0),
            mp_uint(1),
            mp_array([]),
            mp_str(name),
            mp_bin(sha256(b"KAT outlet description")),
            mp_str(admin_text),
            mp_bin(fixture_digest("outlet schema")),
            mp_bin(fixture_digest("outlet implementation")),
            mp_bin(empty_array_hash),
            mp_none(),
            mp_bin(empty_array_hash),
            mp_uint(GENESIS_OUTLET_CREATED_AT),
            mp_bin(fixture_digest("admin genesis head")),
            mp_bin(signature),
        ]
    )


def genesis_outlet_v3_digest(context_term: bytes) -> bytes:
    """The genesis outlet's V3 digest under `context_term` (`05-contexts.md`
    §5.4.1, "Signature scope")."""
    admin_text = scp_text_form(identifier_bytes(CTX_ADMIN))
    empty_array_hash = sha256(b"\x90")
    assert len(context_term) == 32
    return sha256(
        b"SCP-OUTLET-REGISTRATION-V3:",
        context_term,
        var_field("kat-outlet"),
        b"\x00",
        b"\x01",
        empty_array_hash,
        var_field("KAT outlet"),
        sha256(b"KAT outlet description"),
        var_field(admin_text),
        fixture_digest("outlet schema"),
        fixture_digest("outlet implementation"),
        empty_array_hash,
        sha256(b"\x00"),
        empty_array_hash,
        u64(GENESIS_OUTLET_CREATED_AT),
        fixture_digest("admin genesis head"),
    )


def genesis_outlet_term(unsigned_entries: list[bytes]) -> dict:
    """A genesis outlet's context term (`05-contexts.md` §5.4.1): `c_0` is the
    RFC 8785 form of the genesis `ContextParams` whose `outlets` are
    `unsigned_entries`, each header with its signature replaced by 64 zero
    bytes; `rest_digest_0` is `rest_digest` with `params_hash` replaced by
    SHA-256(`c_0`)."""
    for entry in unsigned_entries:
        assert entry[-66:-64] == b"\xc4\x40" and entry[-64:] == bytes(64)
    c_0 = jcs(genesis_params([entry.hex() for entry in unsigned_entries]))
    params_hash_0 = sha256(c_0)
    set_digest = sha256(b"SCP-CONTEXT-OPERATOR-SET-V1:", genesis_operator_set())
    rest_digest_0 = sha256(b"SCP-CONTEXT-GENESIS-REST-V1:", genesis_rest_with(params_hash_0))
    term = sha256(b"SCP-OUTLET-GENESIS-CONTEXT-V1:", set_digest, rest_digest_0)
    return {
        "c_0": c_0,
        "params_hash_0": params_hash_0,
        "set_digest": set_digest,
        "rest_digest_0": rest_digest_0,
        "term": term,
    }


def genesis_outlet() -> dict:
    """The genesis outlet: its header, which the genesis `ContextParams` list
    in `outlets`, signed by the admin operator under the genesis term
    (`05-contexts.md` §5.4.1)."""
    unsigned = outlet_header("kat-outlet", "KAT outlet", bytes(64))
    term = genesis_outlet_term([unsigned])
    digest = genesis_outlet_v3_digest(term["term"])
    signature = ecdsa_sign(REF_KEY_1.d, digest)
    assert ecdsa_verify(REF_KEY_1.point, digest, signature)
    header = outlet_header("kat-outlet", "KAT outlet", signature)
    assert header[:-64] == unsigned[:-64]
    return {"header": header, "digest": digest, "signature": signature, **term}


def genesis_outlet_header() -> bytes:
    """The genesis outlet's `OutletRegistrationHeader` bytes (`05-contexts.md`
    §5.4.1), which the genesis `ContextParams` list in `outlets`."""
    return genesis_outlet()["header"]


def genesis_params(outlets: list[str] | None = None) -> dict:
    """The 39 fields of the Vector 101 and 111 context's genesis `ContextParams`
    (`05-contexts.md` §5.12.3.5). `roles` lists no built-in role (§5.5.1).
    `outlets` replaces the signed genesis outlet's entry, as `c_0` does
    (§5.4.1)."""
    ceiling = sorted(
        [
            "governance:propose",
            "governance:vote",
            "member:invite",
            "member:remove",
            "messages:read",
            "messages:write",
            "metadata:edit",
            "outlet:call:*",
            "outlet:query:*",
            "role:assign",
        ],
        key=str.encode,
    )
    admin_text = scp_text_form(identifier_bytes(CTX_ADMIN))
    return {
        "mode": "Encrypted",
        "ceiling": ceiling,
        "ceiling_policy": "Immutable",
        "promotion_policy": "NoPromotion",
        "roles": [],
        "outlets": [genesis_outlet_header().hex()] if outlets is None else outlets,
        "outlet_registration_policy": {"rules": []},
        "node_list": None,
        "ttl": 3600,
        "memory_scope": "Full",
        "governance": {"SingleAdmin": {"admin_did": admin_text}},
        "template_id": None,
        "economic_policy": None,
        "metadata_visibility": {
            k: "PreJoin"
            for k in [
                "member_count",
                "context_age",
                "creator_identity",
                "name",
                "description",
                "economic_policy",
                "outlet_interface_count",
                "child_context_info",
            ]
        },
        "projection_policy": None,
        "counterparty_policy": "Redacted",
        "participation_requirements": [],
        "capability_requirements": [],
        "consequence_rules": [],
        "allow_automatic_access_revocation": False,
        "min_protocol_version": None,
        "extensions": [],
        "pseudonym_rotation": None,
        "max_chain_depth": None,
        "max_nesting_depth": None,
        "session_cap": None,
        "stream_window_default": 32,
        "stream_credit_stall_secs": 30,
        "stream_cancel_ack_secs": 5,
        "stream_ucan_recheck_secs": 10,
        "max_concurrent_inbound_streams_per_invoker": 8,
        "max_concurrent_inbound_streams_per_origin_invoker": 16,
        "max_concurrent_inbound_streams_per_outlet": 128,
        "stream_seal_idle_secs": 45,
        "stream_max_duration_secs": 900,
        "epoch_retention": 8,
        "context_metadata_key": fixture_digest("context metadata key").hex(),
        "predecessor_root": None,
        "parents": [],
    }


def context_params_c() -> bytes:
    """`c`, the RFC 8785 form of `genesis_params()`; `params_hash` is
    SHA-256(`c`) (`05-contexts.md` §5.12.3.5, §5.16.6)."""
    params = genesis_params()
    assert len(params) == 39
    c = jcs(params)
    assert jcs(json.loads(c)) == c
    return c


def vector_101_operators() -> dict:
    """Vector 101's two operators by identifier: role, signing key, genesis
    head digest and key position."""
    return {
        identifier_bytes(CTX_ADMIN): ("admin", REF_KEY_1, fixture_digest("admin genesis head"), 3),
        identifier_bytes(CTX_MEMBER): ("member", REF_KEY_2, fixture_digest("member genesis head"), 0),
    }


CONTEXT_CREATED_AT = 1_700_000_000


def parse_genesis_record(record: bytes) -> dict:
    """Parse a genesis record from its bytes alone, as `05-contexts.md`
    §5.16.6 "Strict parsing" reads it: `operator_set`, whose `n` is bounded
    before any read by `n`; `genesis_rest` field by field; `n` signatures;
    and bytes after the last signature only when `pair_digest` is not zero,
    `n` is 1 and those bytes are exactly 96. Returns `operator_set`,
    `operators`, `genesis_rest`, `pair_digest`, `signatures` and `tail`;
    fails on any byte that rule rejects. It does not run the "Standing pair"
    validity rule, which `check_standing_pair` runs."""
    assert len(record) >= 8, "genesis record: shorter than BE32(threshold) || BE32(n)"
    n = int.from_bytes(record[4:8], "big")
    assert 1 <= n <= 16, f"genesis record: n = {n} lies outside 1 to 16"
    set_end = 40 + 32 * n
    assert len(record) >= set_end, "genesis record: operator_set truncated"
    operator_set = record[:set_end]
    operators = [operator_set[8 + 32 * i : 40 + 32 * i] for i in range(n)]
    pos = set_end

    def take(count: int, what: str) -> bytes:
        nonlocal pos
        assert len(record) >= pos + count, f"genesis record: {what} truncated at byte {pos}"
        value = record[pos : pos + count]
        pos += count
        return value

    take(32, "params_hash")
    for i in range(n):
        take(32, f"key_state_head {i}")
        role_len = take(1, f"role length {i}")[0]
        assert 1 <= role_len <= 64, f"genesis record: role {i} length {role_len} lies outside 1 to 64"
        role = take(role_len, f"role {i}")
        role.decode("utf-8")
    take(32, "creator")
    pair_digest = take(32, "pair_digest")
    has_predecessor = take(1, "has_predecessor")[0]
    assert has_predecessor in (0, 1), f"genesis record: has_predecessor = {has_predecessor}"
    if has_predecessor == 1:
        take(136, "predecessor")
    take(8, "created_at_secs")
    take(32, "nonce")
    genesis_rest = record[set_end:pos]
    signatures = take(64 * n, "signatures")
    tail = record[pos:]
    if tail:
        assert pair_digest != bytes(32) and n == 1 and len(tail) == 96, (
            f"genesis record: {len(tail)} bytes after the last signature, n = {n}, "
            f"pair_digest {'zero' if pair_digest == bytes(32) else 'not zero'}"
        )
    return {
        "operator_set": operator_set,
        "operators": operators,
        "genesis_rest": genesis_rest,
        "pair_digest": pair_digest,
        "signatures": signatures,
        "tail": tail,
    }


def check_standing_pair(parsed: dict, pair: tuple[bytes, bytes] | None) -> None:
    """Run the `05-contexts.md` §5.16.6 "Standing pair" validity rule on a
    record that `parse_genesis_record` returned, as a party that holds both
    identifiers of the pair runs it. `pair` is (`id_lo`, `id_hi`), or None
    for a record that founds no standing pair. Checks that `pair_digest`
    matches the pair, that every operator is `id_lo` or `id_hi`, and that the
    record carries a consent tail exactly when its operators exclude `id_lo`.
    It does not verify the consent signature."""
    if pair is None:
        assert parsed["pair_digest"] == bytes(32), "standing pair: pair_digest not zero, but no pair given"
        assert parsed["tail"] == b"", "standing pair: consent tail on a record that founds no pair"
        return
    id_lo, id_hi = pair
    assert id_lo < id_hi, "standing pair: id_lo must sort before id_hi"
    assert parsed["pair_digest"] == sha256(b"SCP-STANDING-PAIR-V1:", id_lo, id_hi), (
        "standing pair: pair_digest does not match the pair"
    )
    assert all(op in (id_lo, id_hi) for op in parsed["operators"]), (
        "standing pair: an operator is neither id_lo nor id_hi"
    )
    if id_lo in parsed["operators"]:
        assert parsed["tail"] == b"", "standing pair: id_lo is an operator, so the record carries no consent tail"
    else:
        assert len(parsed["tail"]) == 96, "standing pair: id_lo is not an operator, so the record needs a consent tail"


def genesis_operator_set() -> bytes:
    """Vector 101's `operator_set` (`05-contexts.md` §5.16.6)."""
    order = sorted(vector_101_operators())
    operator_set = u32(2) + u32(len(order)) + b"".join(order) + identifier_bytes(CTX_ADMIN)
    assert len(operator_set) == 40 + 32 * len(order)
    return operator_set


def genesis_rest_with(params_hash: bytes) -> bytes:
    """Vector 101's `genesis_rest` with `params_hash` (`05-contexts.md`
    §5.16.6); a genesis outlet's term reads it with SHA-256(`c_0`) (§5.4.1)."""
    ops = vector_101_operators()
    assert len(params_hash) == 32
    genesis_rest = params_hash
    for op in sorted(ops):
        role = ops[op][0].encode()
        assert 1 <= len(role) <= 64
        genesis_rest += ops[op][2] + u8(len(role)) + role
    genesis_rest += identifier_bytes(CTX_ADMIN) + bytes(32) + u8(0) + u64(CONTEXT_CREATED_AT)
    return genesis_rest + fixture_digest("genesis nonce")


def vector_101_genesis() -> dict:
    """Vector 101's genesis record, the one §25.37's context is founded from
    (`05-contexts.md` §5.16.4, §5.16.6): `operator_set`, `genesis_rest`,
    `set_digest`, `rest_digest`, `genesis_hash`, `context_id` and `record`.
    Every vector that reads one of these values takes it from here, so a
    change to the genesis construction reaches them all."""
    ops = vector_101_operators()
    order = sorted(ops)
    operator_set = genesis_operator_set()
    genesis_rest = genesis_rest_with(sha256(context_params_c()))
    set_digest = sha256(b"SCP-CONTEXT-OPERATOR-SET-V1:", operator_set)
    rest_digest = sha256(b"SCP-CONTEXT-GENESIS-REST-V1:", genesis_rest)
    genesis_hash = sha256(b"SCP-CONTEXT-GENESIS-V2:", set_digest, rest_digest)
    context_id = "ctx-" + sha256(b"SCP-CONTEXT-ID-V1:", genesis_hash).hex()
    signatures = b""
    for op in order:
        key = ops[op][1]
        signature = ecdsa_sign(key.d, genesis_hash)
        assert ecdsa_verify(key.point, genesis_hash, signature)
        signatures += signature
    record = operator_set + genesis_rest + signatures
    # Re-read the record as a strict reader does (§5.16.6, "Strict parsing"),
    # run the "Standing pair" rule on it (Vector 101 founds no pair), and
    # recompute the digests from the parts the parse returned.
    parsed = parse_genesis_record(record)
    check_standing_pair(parsed, None)
    read_set, read_rest = parsed["operator_set"], parsed["genesis_rest"]
    assert read_set == operator_set and read_rest == genesis_rest
    assert parsed["signatures"] == signatures and parsed["tail"] == b""
    assert genesis_hash == sha256(
        b"SCP-CONTEXT-GENESIS-V2:",
        sha256(b"SCP-CONTEXT-OPERATOR-SET-V1:", read_set),
        sha256(b"SCP-CONTEXT-GENESIS-REST-V1:", read_rest),
    )
    return {
        "operator_set": operator_set,
        "genesis_rest": genesis_rest,
        "set_digest": set_digest,
        "rest_digest": rest_digest,
        "genesis_hash": genesis_hash,
        "context_id": context_id,
        "record": record,
    }


def vector_103_confirmation() -> tuple[bytes, bytes]:
    """Vector 103's `founding_digest` and the admin operator's founding
    confirmation over it (`05-contexts.md` §5.16.7, "Founding
    confirmation"), which Vector 147's founding confirmations carry."""
    admin_key = REF_KEY_1
    ops = vector_101_operators()
    admin = identifier_bytes(CTX_ADMIN)
    genesis_hash = vector_101_genesis()["genesis_hash"]
    entry_digest_2 = fixture_digest("founding entry digest 2")
    head = ops[admin][2]
    founding_digest = sha256(
        b"SCP-CONTEXT-FOUNDING-OK-V1:", genesis_hash, admin, head, entry_digest_2
    )
    signature = ecdsa_sign(admin_key.d, founding_digest)
    assert ecdsa_verify(admin_key.point, founding_digest, signature)
    confirmation = admin + head + entry_digest_2 + signature
    assert len(confirmation) == 160
    return founding_digest, confirmation


def vector_146_child_params() -> bytes:
    """Vector 146's `child_params` (`05-contexts.md` §5.9.1 item 7): Vector
    111's `c` as `c_child`, Vector 101's admin as `creator` and
    `leaf_operator`, `operator_threshold` 2, and Vector 101's two operators
    in ascending byte order with their roles."""
    ops = vector_101_operators()
    admin = identifier_bytes(CTX_ADMIN)
    c = context_params_c()
    entries = b"".join(
        op + u8(len(ops[op][0].encode())) + ops[op][0].encode() for op in sorted(ops)
    )
    return u32(len(c)) + c + admin + u32(2) + u32(len(ops)) + entries + admin


def emit_child_params() -> None:
    section("§25.37 Vector 146 child_params and match_hash")
    child_params = vector_146_child_params()
    c = context_params_c()
    tail = child_params[4 + len(c):]
    assert child_params[:4] == u32(len(c)) and child_params[4 : 4 + len(c)] == c
    match_hash = sha256(b"SCP-CHILD-MATCH-V1:", child_params)
    action_bytes = json.dumps(
        {"CreateChildContext": {"match_hash": hexs(match_hash)}}, separators=(",", ":")
    ).encode()
    assert len(action_bytes) == 104
    emit("vector_146.child_params_len", len(child_params))
    emit_hex("vector_146.child_params_after_c", tail)
    emit_hex("vector_146.child_params_sha256", sha256(child_params))
    emit_hex("vector_146.match_hash", match_hash)
    emit("vector_146.action_bytes", action_bytes.decode())


def emit_context_leaf_commits() -> None:
    section("§25.37 Vectors 101-110 Commits a context leaf authors")
    ops = vector_101_operators()
    order = sorted(ops)
    admin = identifier_bytes(CTX_ADMIN)

    # --- Vector 101: a genesis record with roles and a creator, committed as
    # genesis_hash over set_digest and rest_digest.
    genesis = vector_101_genesis()
    genesis_hash, context_id = genesis["genesis_hash"], genesis["context_id"]
    emit("vector_101.operator_order", ",".join(ops[op][0] for op in order))
    emit("vector_101.operator_set_len", len(genesis["operator_set"]))
    emit_hex("vector_101.operator_set", genesis["operator_set"])
    emit("vector_101.genesis_rest_len", len(genesis["genesis_rest"]))
    emit_hex("vector_101.genesis_rest", genesis["genesis_rest"])
    emit_hex("vector_101.set_digest", genesis["set_digest"])
    emit_hex("vector_101.rest_digest", genesis["rest_digest"])
    emit_hex("vector_101.genesis_hash", genesis_hash)
    emit("vector_101.context_id", context_id)
    emit("vector_101.genesis_record_len", len(genesis["record"]))
    emit_hex("vector_101.genesis_record_sha256", sha256(genesis["record"]))

    # --- Vector 102: the founding key positions at position 2.
    positions = [
        position_element(scp_text_form(op), [(ops[op][3], ops[op][2])]) for op in order
    ]
    for op, element in zip(order, positions):
        emit(f"vector_102.position_{ops[op][0]}", jcs(element).decode())
    emit_hex("vector_102.key_positions_hash", key_positions_hash(positions))

    # --- Vector 103: the admin operator's founding confirmation.
    founding_digest, confirmation = vector_103_confirmation()
    emit_hex("vector_103.founding_digest", founding_digest)
    emit_hex("vector_103.founding_confirmation", confirmation)

    # --- Vector 104: a proposal ID with expires_epoch and a vote that approves it.
    action_bytes = json.dumps(
        {"AddMember": {"did": ID_NEW_MEMBER, "role": "member"}}, separators=(",", ":")
    ).encode()
    proposal_preimage = canonical_preimage(
        "SCP-PROPOSAL-V2:",
        var_field(context_id),
        var_field(ID_PROPOSER),
        var_field(action_bytes),
        u64(4),
        u64(7),
    )
    proposal_id = sha256(proposal_preimage)
    emit("vector_104.proposal_preimage_len", len(proposal_preimage))
    emit_hex("vector_104.proposal_preimage", proposal_preimage)
    emit_hex("vector_104.proposal_id", proposal_id)
    proposer_leaf_key_hash = sha256(REF_KEY_3.uncompressed)
    governance_proposal_preimage = canonical_preimage(
        "SCP-GOVERNANCE-PROPOSAL-V1:",
        var_field(context_id),
        fixed_field(proposal_id),
        fixed_field(proposer_leaf_key_hash),
    )
    governance_proposal_digest = sha256(governance_proposal_preimage)
    governance_proposal_signature = ecdsa_sign(REF_KEY_3.d, governance_proposal_digest)
    assert ecdsa_verify(REF_KEY_3.point, governance_proposal_digest, governance_proposal_signature)
    emit_hex("vector_104.proposer_leaf_key_hash", proposer_leaf_key_hash)
    emit("vector_104.governance_proposal_preimage_len", len(governance_proposal_preimage))
    emit_hex("vector_104.governance_proposal_preimage", governance_proposal_preimage)
    emit_hex("vector_104.governance_proposal_canonical_hash", governance_proposal_digest)
    emit_hex("vector_104.governance_proposal_signature", governance_proposal_signature)
    leaf_key_hash = sha256(REF_KEY_2.uncompressed)
    vote_preimage = canonical_preimage(
        "SCP-VOTE-V2:",
        var_field(context_id),
        fixed_field(proposal_id),
        u8(0),
        var_field(ID_VOTER),
        fixed_field(leaf_key_hash),
        u64(7),
    )
    vote_digest = sha256(vote_preimage)
    vote_signature = ecdsa_sign(REF_KEY_2.d, vote_digest)
    assert ecdsa_verify(REF_KEY_2.point, vote_digest, vote_signature)
    emit_hex("vector_104.vote_leaf_key_hash", leaf_key_hash)
    emit("vector_104.vote_preimage_len", len(vote_preimage))
    emit_hex("vector_104.vote_preimage", vote_preimage)
    emit_hex("vector_104.vote_canonical_hash", vote_digest)
    emit_hex("vector_104.vote_signature", vote_signature)

    # --- Vector 105: governance_epoch over Commits acting as A, A, B, K5, A.
    run = governance_epoch_run([ID_ALICE, ID_ALICE, ID_BOB, None, ID_ALICE])
    assert [e for e, _ in run] == [1, 1, 2, 2, 3]
    for i, (epoch, actor) in enumerate(run):
        emit(f"vector_105.after_{i + 1}", f"{epoch} {actor}")

    # --- Vector 106: an executing Commit's two leaves, actor_did the proposer.
    prev = fixture_digest("executing commit prev leaf")
    timestamp = 1_700_000_100
    joined_payload = mp_array([mp_str(ID_NEW_MEMBER), mp_str("member")])
    joined = ctx_event_bytes("MemberJoined", ID_PROPOSER, timestamp, 5, joined_payload, prev)
    joined_hash = leaf_hash(joined)
    executed_payload = mp_array(
        [mp_str(ID_NEW_MEMBER), mp_str("AddMember"), mp_bin(proposal_id), mp_bin(action_bytes)]
    )
    executed = ctx_event_bytes(
        "GovernanceActionExecuted", ID_PROPOSER, timestamp, 6, executed_payload, joined_hash
    )
    emit("vector_106.member_joined_len", len(joined))
    emit_hex("vector_106.member_joined", joined)
    emit_hex("vector_106.member_joined_leaf_hash", joined_hash)
    emit("vector_106.action_executed_len", len(executed))
    emit_hex("vector_106.action_executed", executed)
    emit_hex("vector_106.action_executed_leaf_hash", leaf_hash(executed))

    # --- Vector 107: a ContextExpired leaf whose ttl_deadline needs 9 bytes.
    deadline = 4_300_000_000
    expired = ctx_event_bytes(
        "ContextExpired",
        context_id,
        deadline,
        12,
        mp_array([mp_uint(deadline)]),
        fixture_digest("ttl close prev leaf"),
    )
    assert len(expired) <= 289
    emit("vector_107.context_expired_len", len(expired))
    emit_hex("vector_107.context_expired", expired)
    emit_hex("vector_107.context_expired_leaf_hash", leaf_hash(expired))

    # --- Vector 108: an operator claim that names its role.
    claimant = identifier_bytes(CTX_CLAIMANT)
    new_set = sorted([admin, identifier_bytes(CTX_MEMBER), claimant])
    set_digest = sha256(
        b"SCP-CONTEXT-OPERATOR-SET-V1:", u32(2), u32(3), *new_set, admin
    )
    claimant_head = fixture_digest("claimant head")
    role_name = b"member"
    claim_digest = sha256(
        b"SCP-CONTEXT-OPERATOR-CLAIM-V1:",
        genesis_hash,
        claimant,
        claimant_head,
        u64(9),
        fixture_digest("claim head entry digest"),
        set_digest,
        u8(len(role_name)),
        role_name,
    )
    claim_signature = ecdsa_sign(REF_KEY_3.d, claim_digest)
    assert ecdsa_verify(REF_KEY_3.point, claim_digest, claim_signature)
    emit_hex("vector_108.set_digest", set_digest)
    emit_hex("vector_108.claim_digest", claim_digest)
    emit_hex("vector_108.claim_signature", claim_signature)

    # --- Vector 109: an equivocation proof whose entries carry full signature sets.
    hosts = {
        op: keypair_from_seed(REF_SEED_3, f"SCP test vector host key {ops[op][0]}".encode(), "host")
        for op in order
    }
    position = 7
    previous = fixture_digest("equivocation previous entry")
    entries = []
    for label in ("a", "b"):
        item_hash = fixture_digest(f"equivocation item {label}")
        digest = sha256(
            b"SCP-CONTEXT-CHAIN-V2:", genesis_hash, u64(position), item_hash, previous
        )
        signed = b"".join(record_sig(digest, op, hosts[op], ops[op][2]) for op in order)
        entry = genesis_hash + u64(position) + item_hash + previous + u32(len(order)) + signed
        entries.append((digest, entry))
    entries.sort()
    for op in order:
        emit_hex(f"vector_109.host_key_{ops[op][0]}", hosts[op].compressed)
        # The private scalar, so a test signs record signatures under this
        # host key without a seed label scp-crypto's `SeedLabel` lacks.
        emit_hex(f"vector_109.host_scalar_{ops[op][0]}", hosts[op].d.to_bytes(32, "big"))
    for i, (digest, entry) in enumerate(entries, 1):
        emit_hex(f"vector_109.entry_digest_{i}", digest)
        emit(f"vector_109.chain_entry_{i}_len", len(entry))
        emit_hex(f"vector_109.chain_entry_{i}_sha256", sha256(entry))
    core = b"\x01" + b"".join(u32(len(e)) + e for _, e in entries)
    # The assignment tail (`09-security-model.md` §9.9.3): Vector 111's two
    # host assignments, in ascending operator order, which name these host
    # keys. `evidence_hash` is over `evidence_core` alone.
    _hosts, _wraps, assignments = vector_111_assignments()
    assert all(assignments[op][1][32 + 8 : 32 + 8 + 33] == hosts[op].compressed for op in order)
    evidence = core + u32(len(order)) + b"".join(assignments[op][1] for op in order)
    emit("vector_109.evidence_len", len(evidence))
    emit_hex("vector_109.evidence_sha256", sha256(evidence))
    emit("vector_109.evidence_core_len", len(core))
    emit_hex("vector_109.evidence_core_sha256", sha256(core))
    emit_hex("vector_109.evidence_hash", sha256(b"SCP-CONTEXT-EVIDENCE-V1:", core))

    # --- Vector 110: context_update_run.
    for name, items in (("with_move", ["K5", "move", "K5"]), ("without", ["K5", "K5"])):
        steps = context_update_run(items)
        emit(f"vector_110.{name}", "; ".join(f"{i} {v} run={r}" for i, v, r in steps))


def mls_varint(n: int) -> bytes:
    """RFC 9420 §2.1.2 variable-length size, minimal encoding."""
    if n < 1 << 6:
        return bytes([n])
    if n < 1 << 14:
        return (0x4000 | n).to_bytes(2, "big")
    assert n < 1 << 30
    return (0x80000000 | n).to_bytes(4, "big")


def mls_opaque(data: bytes) -> bytes:
    return mls_varint(len(data)) + data


def vector_111_assignments() -> tuple[dict, dict, dict]:
    """Vector 111's host keys, host wrapping keys and host assignments, one
    per Vector 101 operator, keyed by operator (`05-contexts.md` §5.16.5
    "Host assignment"). Returns (`hosts`, `wraps`, `assignments`), where each
    `assignments[op]` is (`assignment_digest`, `assignment`). Vector 111's
    start record and Vector 49's node-list record both read them here, so
    the two cannot drift apart."""
    ops = vector_101_operators()
    order = sorted(ops)
    genesis_hash = vector_101_genesis()["genesis_hash"]
    # Host keys as Vector 109 derives them; host wrapping keys by the same rule.
    hosts = {
        op: keypair_from_seed(
            REF_SEED_3, f"SCP test vector host key {ops[op][0]}".encode(), "host"
        )
        for op in order
    }
    wraps = {
        op: keypair_from_seed(
            REF_SEED_3, f"SCP test vector host wrap key {ops[op][0]}".encode(), "wrap"
        )
        for op in order
    }
    assignments = {}
    for op in order:
        digest = sha256(
            b"SCP-CONTEXT-HOST-ASSIGN-V1:",
            genesis_hash,
            op,
            u64(0),
            hosts[op].compressed,
            wraps[op].compressed,
            ops[op][2],
        )
        signature = ecdsa_sign(ops[op][1].d, digest)
        assert ecdsa_verify(ops[op][1].point, digest, signature)
        assignment = (
            op
            + u64(0)
            + hosts[op].compressed
            + wraps[op].compressed
            + ops[op][2]
            + signature
        )
        assert len(assignment) == 202
        assignments[op] = (digest, assignment)
    return hosts, wraps, assignments


NODE_LIST_URLS = ["wss://node.example.com/scp/v1", "wss://node2.example.com/scp/v1"]


def parse_node_list_frame(frame: bytes) -> dict:
    """Read a `0x06` frame field by field, as `09-security-model.md` §9.6.3
    and §9.10.12 lay it out, failing on any byte the layout does not take:
    `operator_set` with `n` bounded before any read by `n`, then
    `rest_digest`, `sequence`, `m` assignments, `e` URLs and `k` record
    signatures, and no byte after the last."""
    assert frame[0] == 0x06, "node-list frame: version is not 0x06"
    pos = 1

    def take(count: int, what: str) -> bytes:
        nonlocal pos
        assert len(frame) >= pos + count, (
            f"node-list frame: {what} truncated at byte {pos}"
        )
        value = frame[pos : pos + count]
        pos += count
        return value

    genesis_hash = take(32, "genesis_hash")
    threshold = take(4, "operator_threshold")
    n_bytes = take(4, "n")
    n = int.from_bytes(n_bytes, "big")
    assert 1 <= n <= 16, f"node-list frame: n = {n} lies outside 1 to 16"
    operators = [take(32, f"operator {i}") for i in range(n)]
    leaf = take(32, "leaf_operator")
    operator_set = threshold + n_bytes + b"".join(operators) + leaf
    rest_digest = take(32, "rest_digest")
    sequence = int.from_bytes(take(8, "sequence"), "big")
    m = int.from_bytes(take(4, "m"), "big")
    assert m <= n, f"node-list frame: m = {m} exceeds n = {n}"
    assignments = [take(202, f"assignment {i}") for i in range(m)]
    e = int.from_bytes(take(4, "e"), "big")
    urls = []
    for i in range(e):
        length = int.from_bytes(take(4, f"url {i} length"), "big")
        urls.append(take(length, f"url {i}").decode("utf-8"))
    k = int.from_bytes(take(4, "k"), "big")
    assert k <= 16, f"node-list frame: k = {k} exceeds MAX_OPERATORS"
    record_sigs = [take(161, f"record_sig {i}") for i in range(k)]
    assert pos == len(frame), (
        f"node-list frame: {len(frame) - pos} bytes after the last record_sig"
    )
    return {
        "genesis_hash": genesis_hash,
        "operator_set": operator_set,
        "rest_digest": rest_digest,
        "sequence": sequence,
        "assignments": assignments,
        "urls": urls,
        "record_sigs": record_sigs,
    }


def emit_child_extension(close: dict) -> None:
    """Vector 156, a child context's `0xFF02` extension (`05-contexts.md`
    §5.12.3.5 `parents` row, §5.13.3 rule 5): the child's `c` is Vector
    111's with a `parents` member naming two parents, Vector 111's context
    and a second one, and `parent_governance_hash` is SHA-256 of that
    member's RFC 8785 form. The extension is Vector 111's with the four
    members the child's genesis sets, `context_id`, `genesis_hash`,
    `parent_context_ids` and `parent_governance_hash`; every other member
    keeps Vector 111's value, so the vector pins rule 5 and the encoding,
    not a founding region."""
    section("§25.37 Vector 156 a child context's 0xFF02 extension")
    parent_ids = [
        vector_101_genesis()["context_id"],
        "ctx-" + sha256(b"SCP-CONTEXT-ID-V1:", fixture_digest("second parent genesis")).hex(),
    ]
    config = {
        "can_close_child": False,
        "can_evict_members": False,
        "can_restrict_ceiling": False,
        "on_sever": "preserve_membership",
        "requires_approval_for": [],
    }
    # General rule 7 orders the member by each element's RFC 8785 bytes.
    parents = sorted(
        ({"config": config, "context_id": p} for p in parent_ids), key=jcs
    )
    params = genesis_params()
    params["parents"] = parents
    c_child = jcs(params)
    assert jcs(json.loads(c_child)) == c_child
    parents_bytes = jcs(parents)
    assert parents_bytes == jcs(json.loads(c_child)["parents"])
    parent_governance_hash = sha256(parents_bytes)
    genesis_rest = genesis_rest_with(sha256(c_child))
    set_digest = sha256(b"SCP-CONTEXT-OPERATOR-SET-V1:", genesis_operator_set())
    rest_digest = sha256(b"SCP-CONTEXT-GENESIS-REST-V1:", genesis_rest)
    genesis_hash = sha256(b"SCP-CONTEXT-GENESIS-V2:", set_digest, rest_digest)
    context_id = "ctx-" + sha256(b"SCP-CONTEXT-ID-V1:", genesis_hash).hex()
    extension = dict(close["extension"])
    extension["context_id"] = context_id
    extension["genesis_hash"] = genesis_hash.hex()
    extension["parent_context_ids"] = sorted(parent_ids, key=str.encode)
    extension["parent_governance_hash"] = parent_governance_hash.hex()
    assert len(extension) == 24
    extension_bytes = jcs(extension)
    emit("vector_156.parents", parents_bytes.decode())
    emit_hex("vector_156.params_hash", sha256(c_child))
    emit_hex("vector_156.genesis_hash", genesis_hash)
    emit("vector_156.context_id", context_id)
    emit_hex("vector_156.parent_governance_hash", parent_governance_hash)
    emit("vector_156.extension_len", len(extension_bytes))
    emit("vector_156.extension", extension_bytes.decode())
    emit_hex("vector_156.extension_sha256", sha256(extension_bytes))


def emit_node_list() -> None:
    """Vector 49, a node-list record (`09-security-model.md` §9.6.3) and its
    `0x06` frame (§9.10.12). Vector 101's context is the node-list context:
    its `operator_set`, `rest_digest` and `genesis_hash`; Vector 111's two
    host assignments; sequence 1; two URLs in ascending byte order; and a
    `record_sig` of each operator under its Vector 111 host key at the
    `key_state_head` its assignment names, in ascending operator order."""
    section("§25.27 Vector 49 node-list record")
    ops = vector_101_operators()
    order = sorted(ops)
    genesis = vector_101_genesis()
    operator_set, rest_digest = genesis["operator_set"], genesis["rest_digest"]
    genesis_hash = genesis["genesis_hash"]
    hosts, _wraps, assignments = vector_111_assignments()
    sequence = 1
    urls = [url.encode() for url in NODE_LIST_URLS]
    assert urls == sorted(urls) and len(set(urls)) == len(urls), (
        "URLs strictly ascending"
    )

    entries_preimage = u32(len(urls)) + b"".join(u32(len(url)) + url for url in urls)
    assert len(entries_preimage) == 4 + 33 + 34
    entries_hash = sha256(entries_preimage)
    preimage = (
        b"SCP-NODE-LIST-V1:"
        + genesis_hash
        + u64(sequence)
        + u32(len(order))
        + b"".join(assignments[op][0] for op in order)
        + entries_hash
    )
    assert len(preimage) == 17 + 32 + 8 + 4 + 64 + 32
    node_list_digest = sha256(preimage)
    sigs = {op: record_sig(node_list_digest, op, hosts[op], ops[op][2]) for op in order}
    record = (
        genesis_hash
        + operator_set
        + rest_digest
        + u64(sequence)
        + u32(len(order))
        + b"".join(assignments[op][1] for op in order)
        + entries_preimage
        + u32(len(order))
        + b"".join(sigs[op] for op in order)
    )
    assert len(record) == 32 + 104 + 32 + 8 + 4 + 404 + 4 + 33 + 34 + 4 + 322
    frame = b"\x06" + record
    assert len(frame) == 982

    # Re-read the frame as a strict reader does and recompute every derived
    # value from what the parse returned.
    parsed = parse_node_list_frame(frame)
    assert parsed["genesis_hash"] == genesis_hash
    assert parsed["operator_set"] == operator_set
    assert parsed["rest_digest"] == rest_digest
    assert parsed["sequence"] == sequence
    assert parsed["assignments"] == [assignments[op][1] for op in order]
    assert parsed["urls"] == NODE_LIST_URLS
    assert parsed["record_sigs"] == [sigs[op] for op in order]
    assert parsed["genesis_hash"] == sha256(
        b"SCP-CONTEXT-GENESIS-V2:",
        sha256(b"SCP-CONTEXT-OPERATOR-SET-V1:", parsed["operator_set"]),
        parsed["rest_digest"],
    ), "operator_set and rest_digest recompute the frame's genesis_hash"
    for raw in parsed["record_sigs"]:
        operator, host_key, head, signature = raw[:32], raw[32:65], raw[65:97], raw[97:]
        signer_digest = sha256(
            b"SCP-CONTEXT-RECORD-SIG-V1:", node_list_digest, operator, host_key, head
        )
        assert ecdsa_verify(decode_point(host_key), signer_digest, signature)

    emit_hex("vector_49.operator_set", operator_set)
    emit_hex("vector_49.rest_digest", rest_digest)
    emit_hex("vector_49.genesis_hash", genesis_hash)
    emit("vector_49.sequence", sequence)
    emit("vector_49.assignment_count", len(order))
    for op in order:
        emit_hex(f"vector_49.assignment_digest_{ops[op][0]}", assignments[op][0])
    for i, url in enumerate(NODE_LIST_URLS):
        emit(f"vector_49.url_{i}", url)
    emit_hex("vector_49.entries_preimage", entries_preimage)
    emit_hex("vector_49.entries_hash", entries_hash)
    emit("vector_49.preimage_len", len(preimage))
    emit_hex("vector_49.preimage", preimage)
    emit_hex("vector_49.node_list_digest", node_list_digest)
    for op in order:
        emit_hex(f"vector_49.record_sig_{ops[op][0]}", sigs[op])
    emit("vector_49.record_len", len(record))
    emit_hex("vector_49.frame", frame)
    emit("vector_49.frame_len", len(frame))
    emit_hex("vector_49.routing_id", sha256(b"scp:nls:", genesis_hash))


def emit_founding_region_and_close() -> dict:
    """Vector 111, the founding region of Vector 101's context; Vector 112,
    a close notice for that context's TTL close at position 3; and Vector 113,
    founding evidence over an off-shape position-2 baseline
    (`05-contexts.md` §5.16.5 to §5.16.7; `07-trust-validation-and-
    capabilities.md` §7.3.1.1). Returns Vector 112's `genesis_hash`, its
    position-3 chain entry and that entry's `entry_digest_3`, which Vector
    121's head record carries, and the start item `si` with the assignments
    it lists, which Vector 122's context records carry, and the position-2
    baseline's nine fields, signed frame and `baseline_digest`, which Vector
    122 prints in full."""
    section("§25.37 Vectors 111-113 founding region, close notice and founding evidence")
    admin_key = REF_KEY_1
    admin, member = identifier_bytes(CTX_ADMIN), identifier_bytes(CTX_MEMBER)
    ops = vector_101_operators()
    order = sorted(ops)
    created_at = CONTEXT_CREATED_AT
    c = context_params_c()
    genesis = vector_101_genesis()
    genesis_hash, context_id = genesis["genesis_hash"], genesis["context_id"]
    genesis_record = genesis["record"]
    admin_text, member_text = scp_text_form(admin), scp_text_form(member)

    # Start record at position 1: one host assignment per operator.
    hosts, wraps, assignments = vector_111_assignments()
    all_assignments = b"".join(assignments[op][1] for op in order)

    def signatures(digest: bytes) -> bytes:
        return b"".join(record_sig(digest, op, hosts[op], ops[op][2]) for op in order)

    for op in order:
        emit_hex(f"vector_111.host_wrap_key_{ops[op][0]}", wraps[op].compressed)
        emit_hex(f"vector_111.assignment_digest_{ops[op][0]}", assignments[op][0])
        emit_hex(f"vector_111.assignment_{ops[op][0]}", assignments[op][1])

    # The genesis outlet's registration header (§5.4.1), signed under the
    # genesis term, not under genesis_hash, which commits the signature.
    outlet = genesis_outlet()
    header, v3_digest, outlet_signature = outlet["header"], outlet["digest"], outlet["signature"]
    assert outlet["set_digest"] == genesis["set_digest"]
    assert ecdsa_verify(admin_key.point, v3_digest, outlet_signature)
    # Refusal: the header under genesis_hash, the term of a header a Commit
    # after genesis carries.
    under_genesis_hash = genesis_outlet_v3_digest(genesis_hash)
    assert not ecdsa_verify(admin_key.point, under_genesis_hash, outlet_signature)
    # Refusal: the header under the term of a sibling record whose outlets
    # list alone differs, here by a second genesis outlet.
    sibling = genesis_outlet_term(
        [
            outlet_header("kat-outlet", "KAT outlet", bytes(64)),
            outlet_header("kat-outlet-sibling", "KAT outlet sibling", bytes(64)),
        ]
    )
    assert sibling["set_digest"] == outlet["set_digest"]
    assert sibling["term"] != outlet["term"]
    under_sibling = genesis_outlet_v3_digest(sibling["term"])
    assert not ecdsa_verify(admin_key.point, under_sibling, outlet_signature)
    assert json.loads(c)["outlets"] == [header.hex()]
    emit("vector_111.context_params_len", len(c))
    emit("vector_111.context_params", c.decode())
    emit_hex("vector_111.params_hash", sha256(c))
    emit_hex("vector_111.params_hash_0", outlet["params_hash_0"])
    emit_hex("vector_111.rest_digest_0", outlet["rest_digest_0"])
    emit_hex("vector_111.genesis_outlet_term", outlet["term"])
    emit_hex("vector_111.outlet_v3_digest", v3_digest)
    emit_hex("vector_111.outlet_signature", outlet_signature)
    emit_hex("vector_111.outlet_header", header)
    emit_hex("vector_111.outlet_digest_under_genesis_hash", under_genesis_hash)
    emit_hex("vector_111.sibling_rest_digest_0", sibling["rest_digest_0"])
    emit_hex("vector_111.sibling_outlet_term", sibling["term"])
    emit_hex("vector_111.outlet_digest_under_sibling_term", under_sibling)

    # The F = 4 founding leaves.
    leaves: list[bytes] = []
    prev = bytes(32)

    def add(variant: str, actor: str, payload: bytes) -> None:
        nonlocal prev
        leaf = ctx_event_bytes(variant, actor, created_at, len(leaves), payload, prev)
        leaves.append(leaf)
        prev = leaf_hash(leaf)

    add("ContextCreated", admin_text, mp_array([mp_bin(genesis_hash)]))
    add("OutletRegistered", admin_text, header)
    for op in order:
        text = scp_text_form(op)
        add("MemberJoined", text, mp_array([mp_str(text), mp_str(ops[op][0])]))
    hashes = [leaf_hash(leaf) for leaf in leaves]
    for i, leaf in enumerate(leaves):
        emit(f"vector_111.leaf_{i}_len", len(leaf))
        emit_hex(f"vector_111.leaf_{i}", leaf)
        emit_hex(f"vector_111.leaf_{i}_hash", hashes[i])
    log_head_body = u64(len(leaves)) + merkle_root(hashes) + hashes[-1]
    log_head_hash = sha256(log_head_body)
    emit_hex("vector_111.log_head_body", log_head_body)
    emit_hex("vector_111.log_head_hash", log_head_hash)

    # Position-2 state and the epoch-1 0xFF02 extension.
    ceiling = sorted(
        [
            "governance:propose",
            "governance:vote",
            "member:invite",
            "member:remove",
            "messages:read",
            "messages:write",
            "metadata:edit",
            "outlet:call:*",
            "outlet:query:*",
            "role:assign",
        ],
        key=str.encode,
    )
    governance_state = {
        "members": sorted(
            [[admin_text, "admin"], [member_text, "member"]], key=lambda m: m[0].encode()
        ),
        "memory_scope": genesis_params()["memory_scope"],
        "node_list": genesis_params()["node_list"],
        "outlet_policy": {"rules": []},
        "outlets": [header.hex()],
        "pseudonym_rotation": genesis_params()["pseudonym_rotation"],
        "roles": [],
        "ttl_deadline": created_at + genesis_params()["ttl"],
        "ucan_revocations": [],
        "voters": [admin_text],
    }
    governance_policy = {"SingleAdmin": {"admin_did": admin_text}}
    ttl = 3600
    ttl_deadline = created_at + ttl
    positions = [
        position_element(scp_text_form(op), [(ops[op][3], ops[op][2])]) for op in order
    ]
    key_positions = sorted(positions, key=lambda e: e[0].encode())
    assert key_positions_hash(positions) == sha256(jcs(key_positions))
    operator_set = genesis["operator_set"]
    join_key = fixture_digest("join key")
    extension = {
        "context_id": context_id,
        "genesis_hash": genesis_hash.hex(),
        "context_leaf_index": 0,
        "context_leaf_key": hosts[admin].compressed.hex(),
        "join_key_hash": sha256(b"SCP-CONTEXT-JOIN-KEY-V1:", join_key).hex(),
        "operator_set_hash": sha256(
            b"SCP-CONTEXT-OPERATOR-SET-V2:",
            operator_set,
            u32(len(order)),
            *(assignments[op][0] for op in order),
        ).hex(),
        "creator_did": admin_text,
        "creation_timestamp_secs": created_at,
        "ttl_secs": ttl,
        "promotion_policy": 0,
        "context_mode": 0,
        "governance_policy_hash": sha256(jcs(governance_policy)).hex(),
        "ceiling_policy": 0,
        "ceiling_hash": sha256(jcs(ceiling)).hex(),
        "economic_policy_hash": sha256(b"null").hex(),
        "governance_state_hash": sha256(jcs(governance_state)).hex(),
        "log_head_hash": log_head_hash.hex(),
        "binding_epoch": 0,
        "governance_epoch": 0,
        "governance_actor": None,
        "context_update_run": 0,
        "key_positions_hash": sha256(jcs(key_positions)).hex(),
        "parent_context_ids": [],
        "parent_governance_hash": None,
    }
    assert len(extension) == 24
    extension_bytes = jcs(extension)
    emit("vector_111.governance_state", jcs(governance_state).decode())
    governance_state_hash = sha256(jcs(governance_state))
    assert extension["governance_state_hash"] == governance_state_hash.hex()
    emit_hex("vector_111.governance_state_hash", governance_state_hash)
    emit("vector_111.capability_ceiling", jcs(ceiling).decode())
    emit("vector_111.extension_len", len(extension_bytes))
    emit("vector_111.extension", extension_bytes.decode())
    emit_hex("vector_111.extension_sha256", sha256(extension_bytes))

    # The position-2 baseline.
    entry_digest_2 = fixture_digest("founding entry digest 2")
    fields = [
        genesis_record,
        jcs(governance_state),
        jcs(governance_policy),
        jcs(ceiling),
        b"null",
        jcs(key_positions),
        b"[]",
        u32(2) + all_assignments,
        operator_set,
    ]

    def baseline(values: list[bytes]) -> tuple[bytes, bytes]:
        digest = sha256(
            b"SCP-CONTEXT-BASELINE-V2:",
            genesis_hash,
            u64(2),
            entry_digest_2,
            u32(len(values)),
            *[sha256(v) for v in values],
        )
        body = u64(2) + entry_digest_2 + u32(len(values))
        body += b"".join(u32(len(v)) + v for v in values)
        return digest, body + u32(2) + signatures(digest)

    honest_digest, honest_frame = baseline(fields)
    emit_hex("vector_111.baseline_digest", honest_digest)
    emit("vector_111.baseline_frame_len", len(honest_frame))
    emit_hex("vector_111.baseline_frame_sha256", sha256(honest_frame))
    emit("vector_111.baseline_field_count", len(fields))

    # --- Vector 113: founding evidence, tag 0x04, over a position-2 baseline
    # whose capability_ceiling adds media:voice (`09-security-model.md` §9.9.3
    # step 1). `bh` is the baseline's hash form; `v` reveals no field, because
    # the first condition compares hashes only.
    si = b"\x01" + u32(2) + all_assignments
    item_hash_1 = sha256(b"SCP-CONTEXT-ITEM-V1:", b"\x11", si)
    entry_digest_0 = sha256(
        b"SCP-CONTEXT-CHAIN-V2:", genesis_hash, u64(0), genesis_hash, sha256(b"\x00")
    )
    entry_digest_1 = sha256(
        b"SCP-CONTEXT-CHAIN-V2:", genesis_hash, u64(1), item_hash_1, entry_digest_0
    )
    se = genesis_hash + u64(1) + item_hash_1 + entry_digest_0 + u32(2)
    se += signatures(entry_digest_1)
    off = list(fields)
    off[3] = jcs(sorted(ceiling + ["media:voice"], key=str.encode))
    off_digest, _ = baseline(off)
    assert off_digest != honest_digest

    def hash_form(values: list[bytes], digest: bytes) -> bytes:
        return (
            u64(2)
            + entry_digest_2
            + u32(len(values))
            + b"".join(sha256(v) for v in values)
            + u32(2)
            + signatures(digest)
        )

    for label, values, digest in (
        ("vector_113.evidence", off, off_digest),
        ("vector_113.honest", fields, honest_digest),
    ):
        parts = (genesis_record, c, si, se, hash_form(values, digest), u32(0))
        evidence = b"\x04" + b"".join(u32(len(x)) + x for x in parts)
        emit(label + "_len", len(evidence))
        emit_hex(label + "_hash", sha256(b"SCP-CONTEXT-EVIDENCE-V1:", evidence))
    emit_hex("vector_113.off_baseline_digest", off_digest)
    emit_hex("vector_113.start_entry_digest_1", entry_digest_1)
    emit_hex("vector_113.start_se_sha256", sha256(se))

    # --- Vector 112: the TTL close at position 3, epoch 1, context leaf index 0.
    expired = ctx_event_bytes(
        "ContextExpired",
        context_id,
        ttl_deadline,
        len(leaves),
        mp_array([mp_uint(ttl_deadline)]),
        hashes[-1],
    )
    block_body = mp_array(
        [mp_none(), mp_array([]), mp_array([mp_bin(expired)]), mp_array([])]
    )
    plaintext = u32(len(block_body)) + block_body
    plaintext += bytes(32768 - len(plaintext))
    group_id = sha256(
        b"SCP-MLS-GROUP-ID-V1:",
        genesis_hash,
        bytes.fromhex(genesis_params()["context_metadata_key"]),
    )
    emit_hex("vector_112.group_id", group_id)
    epoch, sender_leaf_index = 1, 0
    block_aad = b"SCPG\x01" + u32(32) + group_id + u64(epoch) + u32(sender_leaf_index)
    leaf_key = sha256(b"SCP test vector governance leaf key")[:16]
    nonce = sha256(b"SCP test vector governance leaf nonce")[:12]
    sealed_block = aes_gcm_encrypt(leaf_key, nonce, plaintext, block_aad)
    assert len(sealed_block) == 32784
    block = b"SCPG\x01" + nonce + u32(32784) + sealed_block
    assert len(block) == 32805
    mls = (
        (1).to_bytes(2, "big")
        + (2).to_bytes(2, "big")
        + mls_opaque(group_id)
        + u64(epoch)
        + b"\x03"
        + mls_opaque(block)
        + mls_opaque(fixture_digest("encrypted sender data"))
        + mls_opaque(sha256(b"SCP test vector private message ciphertext") * 2)
    )
    side = bytes(12)
    item = b"\x03" + u32(len(side)) + side + u32(len(mls)) + mls
    item_hash_3 = sha256(b"SCP-CONTEXT-ITEM-V1:", b"\x10", item)
    entry_digest_3 = sha256(
        b"SCP-CONTEXT-CHAIN-V2:", genesis_hash, u64(3), item_hash_3, entry_digest_2
    )
    entry = (
        genesis_hash
        + u64(3)
        + item_hash_3
        + entry_digest_2
        + u32(2)
        + signatures(entry_digest_3)
    )
    notice = (
        u32(len(entry))
        + entry
        + u32(len(item))
        + item
        + leaf_key
        + u32(sender_leaf_index)
        + u32(2)
        + all_assignments
    )
    salt = fixture_digest("close notice seal salt")
    seal_key = hkdf(join_key, salt, b"SCP-CONTEXT-CLOSE-SEAL-V1", 32)
    # A notice past one blob seals each chunk under CLOSE-CHUNK; this pins
    # that label's bytes with the fixed salt "close notice chunk seal salt".
    chunk_seal_key = hkdf(
        join_key, fixture_digest("close notice chunk seal salt"), b"SCP-CONTEXT-CLOSE-CHUNK-SEAL-V1", 32
    )
    # The notice travels in one blob as `0x00 ‖ notice` (§5.16.7, "Records
    # larger than one blob").
    sealed = salt + aes_gcm_encrypt(seal_key, bytes(12), b"\x00" + notice, genesis_hash)

    # Check 11's replay: open the seal, parse the item, rebuild the block's
    # additional data from the clear fields, open the block under the notice's
    # key, check the zero padding and the canonical body, and find exactly one
    # ContextExpired leaf. Any other 16-byte key fails the AEAD check.
    opened = aes_gcm_decrypt(seal_key, bytes(12), sealed[32:], genesis_hash)
    assert opened[:1] == b"\x00"
    opened = opened[1:]
    assert opened == notice
    entry_len = int.from_bytes(opened[:4], "big")
    assert opened[4 : 4 + entry_len] == entry
    rest = opened[4 + entry_len :]
    item_len = int.from_bytes(rest[:4], "big")
    read_item = rest[4 : 4 + item_len]
    read_key = rest[4 + item_len : 20 + item_len]
    read_index = int.from_bytes(rest[20 + item_len : 24 + item_len], "big")
    assert read_item[0] == 3 and read_item[1:5] == u32(12)
    read_mls = read_item[21:]
    assert read_mls[:4] == b"\x00\x01\x00\x02" and read_mls[4] == 32
    read_group, read_epoch = read_mls[5:37], int.from_bytes(read_mls[37:45], "big")
    assert read_mls[45] == 0x03
    block_len = int.from_bytes(read_mls[46:50], "big") & 0x3FFFFFFF
    read_block = read_mls[50 : 50 + block_len]
    rebuilt_aad = (
        b"SCPG\x01" + u32(32) + read_group + u64(read_epoch) + u32(read_index)
    )
    opened_block = aes_gcm_decrypt(read_key, read_block[5:17], read_block[21:], rebuilt_aad)
    assert opened_block is not None
    body_len = int.from_bytes(opened_block[:4], "big")
    assert opened_block[4 + body_len :] == bytes(32764 - body_len)
    assert opened_block[4 : 4 + body_len] == block_body
    assert block_body[:2] == b"\x94\xc0" and block_body[-1] == 0x90
    wrong_key = bytes(b ^ 0x01 for b in leaf_key)
    assert (
        aes_gcm_decrypt(wrong_key, read_block[5:17], read_block[21:], rebuilt_aad)
        is None
    )
    emit("vector_112.context_expired_len", len(expired))
    emit_hex("vector_112.context_expired", expired)
    emit("vector_112.block_body_len", len(block_body))
    emit_hex("vector_112.block_body", block_body)
    emit_hex("vector_112.block_aad", block_aad)
    emit_hex("vector_112.block_sha256", sha256(block))
    emit("vector_112.mls_len", len(mls))
    emit("vector_112.item_len", len(item))
    emit_hex("vector_112.item_hash", item_hash_3)
    emit_hex("vector_112.entry_digest_3", entry_digest_3)
    emit_hex("vector_112.entry_sha256", sha256(entry))
    emit_hex("vector_112.entry", entry)
    emit("vector_112.notice_len", len(notice))
    emit_hex("vector_112.notice_sha256", sha256(notice))
    emit_hex("vector_112.seal_key", seal_key)
    emit_hex("vector_112.chunk_seal_key", chunk_seal_key)
    emit("vector_112.sealed_len", len(sealed))
    emit_hex("vector_112.sealed_sha256", sha256(sealed))
    return {
        "genesis_hash": genesis_hash,
        "entry": entry,
        "entry_digest_3": entry_digest_3,
        "si": si,
        "assignments": [assignments[op] for op in order],
        "baseline_fields": fields,
        "baseline_frame": honest_frame,
        "baseline_digest": honest_digest,
        "extension": extension,
    }


# ---------------------------------------------------------------------------
# §25.37 Vector 124: one context-leaf leaf (`09-security-model.md` §9.5.2
# "Event"; `07-trust-validation-and-capabilities.md` §7.3.1.1 "The leaf
# bound"). The preimage is "SCP-EVENT-V2:" and the eight §9.5.2 fields in
# table order; the leaf is the 9-element wire array, whose order differs.
# ---------------------------------------------------------------------------


VECTOR_124_TIMESTAMP = 1_700_000_000
VECTOR_124_SEQUENCE = 2


def vector_124_payload_and_prev() -> tuple[bytes, bytes]:
    """Vector 124's `MemberJoined` payload and `prev_hash`."""
    payload = mp_array([mp_str(CTX_MEMBER), mp_str("member")])
    return payload, fixture_digest("context leaf leaf prev hash")


def vector_124_leaf() -> bytes:
    """Vector 124's leaf, which Vector 147's checkpoint leaf carries."""
    payload, prev = vector_124_payload_and_prev()
    return ctx_event_bytes(
        "MemberJoined", CTX_MEMBER, VECTOR_124_TIMESTAMP, VECTOR_124_SEQUENCE, payload, prev
    )


def emit_context_leaf_leaf() -> None:
    section("§25.37 Vector 124 one context-leaf leaf")
    timestamp = VECTOR_124_TIMESTAMP
    sequence = VECTOR_124_SEQUENCE
    payload, prev = vector_124_payload_and_prev()
    preimage = canonical_preimage(
        "SCP-EVENT-V2:",
        u16(4),  # MemberJoined, spec 25 Vector 32's tag table
        var_field(CTX_MEMBER),
        u64(timestamp),
        u64(sequence),
        var_field(payload),
        fixed_field(prev),
        var_field("#ctx"),
        fixed_field(bytes(32)),
    )
    assert len(preimage) == 13 + 2 + 4 + 56 + 8 + 8 + 4 + 66 + 32 + 4 + 4 + 32
    leaf = vector_124_leaf()
    assert leaf == ctx_event_bytes("MemberJoined", CTX_MEMBER, timestamp, sequence, payload, prev)
    assert leaf[0] == 0x99  # a 9-element fixarray
    emit("vector_124.actor_did", CTX_MEMBER)
    emit_hex("vector_124.payload", payload)
    emit_hex("vector_124.prev_hash", prev)
    emit("vector_124.preimage_len", len(preimage))
    emit_hex("vector_124.preimage", preimage)
    emit_hex("vector_124.canonical_hash", sha256(preimage))
    emit("vector_124.leaf_len", len(leaf))
    emit_hex("vector_124.leaf", leaf)
    emit_hex("vector_124.leaf_hash", leaf_hash(leaf))


# ---------------------------------------------------------------------------
# §25.39 Vectors 119 and 120: the join-time key, its seals, its grant and the
# record carrier (`05-contexts.md` §5.16.7 "Join-time key" and "Records
# larger than one blob"; `09-security-model.md` §9.5, §9.18.11).

JOIN_KEY_SEAL_LABELS = (
    "HEAD",
    "DIVERGENCE",
    "RESUBMIT",
    "EVIDENCE",
    "FOUNDING",
    "CLOSE",
    "REATTEST",
    "MISCONDUCT",
)
SEALED_RECORD_FIXTURE = b"SCP test vector sealed record"
MAX_RECORD_CHUNK_BYTES = 261_120


def join_key_seal(join_key: bytes, label: str, genesis_hash: bytes, salt: bytes, pt: bytes) -> bytes:
    """`salt ‖ AES-256-GCM(HKDF-SHA256(salt, join_key, label, 32), 0^96,
    aad = genesis_hash, pt)` (§5.16.7 "Join-time key")."""
    key = hkdf(join_key, salt, f"SCP-CONTEXT-{label}-SEAL-V1".encode(), 32)
    return salt + aes_gcm_encrypt(key, bytes(12), pt, genesis_hash)


def hpke_base_seal_fixed_ephemeral(
    ephemeral: KeyPair, recipient: KeyPair, info: bytes, aad: bytes, pt: bytes
) -> tuple[bytes, bytes]:
    """RFC 9180 §4.1 and §5.1, Base mode, DHKEM(P-256, HKDF-SHA256),
    HKDF-SHA256, AES-128-GCM, single shot (sequence 0), under a given
    ephemeral key. Returns `(enc, ct)`."""
    enc = ephemeral.uncompressed
    dh = ecdh_p256(ephemeral.d, recipient.point)
    assert dh == ecdh_p256(recipient.d, ephemeral.point)
    eae_prk = hpke_labeled_extract(HPKE_SUITE_KEM, b"", b"eae_prk", dh)
    shared_secret = hpke_labeled_expand(
        HPKE_SUITE_KEM, eae_prk, b"shared_secret", enc + recipient.uncompressed, 32
    )
    psk_id_hash = hpke_labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"")
    info_hash = hpke_labeled_extract(HPKE_SUITE, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = hpke_labeled_extract(HPKE_SUITE, shared_secret, b"secret", b"")
    key = hpke_labeled_expand(HPKE_SUITE, secret, b"key", context, 16)
    base_nonce = hpke_labeled_expand(HPKE_SUITE, secret, b"base_nonce", context, 12)
    return enc, aes128_gcm_encrypt(key, base_nonce, pt, aad)


def check_hpke_base_against_rfc9180() -> None:
    """RFC 9180 Appendix A.3.1 (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
    AES-128-GCM, Base mode), sequence number 0: the seal above reproduces the
    RFC's `enc` and ciphertext, so Vector 119's grant rests on the RFC and
    not only on this file."""
    ephemeral = KeyPair(
        int("4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb", 16), "A.3.1 skEm"
    )
    recipient = KeyPair(
        int("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2", 16), "A.3.1 skRm"
    )
    enc, ct = hpke_base_seal_fixed_ephemeral(
        ephemeral,
        recipient,
        bytes.fromhex("4f6465206f6e2061204772656369616e2055726e"),
        bytes.fromhex("436f756e742d30"),
        bytes.fromhex("4265617574792069732074727574682c20747275746820626561757479"),
    )
    assert enc == bytes.fromhex(
        "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac9"
        "8536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4"
    ), "RFC 9180 A.3.1 pkEm"
    assert ct == bytes.fromhex(
        "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f"
        "9076ac232e3ab2523f39513434"
    ), "RFC 9180 A.3.1 sequence 0 ciphertext"


def length_prefixed(*fields: bytes) -> bytes:
    return b"".join(u32(len(f)) + f for f in fields)


def emit_join_key_and_carrier() -> None:
    section("§25.39 Vectors 119-120 The join-time key, its seals and grant, and the record carrier")
    genesis = vector_101_genesis()
    genesis_hash, genesis_record = genesis["genesis_hash"], genesis["record"]
    join_key = fixture_digest("join key")

    # --- Vector 119: join_key_hash, head_route, one seal per label, the grant.
    emit_hex("vector_119.join_key", join_key)
    emit_hex("vector_119.genesis_hash", genesis_hash)
    emit_hex("vector_119.join_key_hash", sha256(b"SCP-CONTEXT-JOIN-KEY-V1:", join_key))
    emit_hex("vector_119.head_route", sha256(b"SCP-CONTEXT-HEADS-V1:", join_key, genesis_hash))
    emit("vector_119.sealed_plaintext", SEALED_RECORD_FIXTURE.decode())
    for label in JOIN_KEY_SEAL_LABELS:
        salt = fixture_digest(f"seal salt {label.lower()}")
        sealed = join_key_seal(join_key, label, genesis_hash, salt, SEALED_RECORD_FIXTURE)
        assert len(sealed) == 32 + len(SEALED_RECORD_FIXTURE) + 16
        name = label.lower()
        emit_hex(f"vector_119.{name}_key", hkdf(join_key, salt, f"SCP-CONTEXT-{label}-SEAL-V1".encode(), 32))
        emit_hex(f"vector_119.{name}_sealed", sealed)

    check_hpke_base_against_rfc9180()
    p_add = 3
    joiner = identifier_bytes(CTX_MEMBER)
    info = b"SCP-CONTEXT-JOIN-KEY-GRANT-V1:" + genesis_hash + u64(p_add) + joiner
    assert len(info) == 102
    enc, ct = hpke_base_seal_fixed_ephemeral(REF_KEY_2, REF_KEY_1, info, b"", join_key)
    grant = enc + ct
    assert len(enc) == 65 and len(ct) == 48 and len(grant) == 113
    emit("vector_119.p_add", p_add)
    emit_hex("vector_119.joiner", joiner)
    emit_hex("vector_119.recipient_public_key", REF_KEY_1.uncompressed)
    emit_hex("vector_119.ephemeral_scalar", REF_KEY_2.private_bytes)
    emit_hex("vector_119.grant_info", info)
    emit_hex("vector_119.join_key_seal", grant)

    # --- Vector 120: founding evidence one byte past one chunk.
    c = context_params_c()
    si = fixture_digest("carrier start item")
    # The second condition allows an empty `se` (09-security-model.md
    # §9.9.3), and a non-empty `se` is a chain entry a reader decodes.
    se = b""
    # `bh` is a baseline hash form (09-security-model.md §9.9.3 step 1) at
    # `p_add` 2 with fixture hashes and no record signature: a reader parses
    # it, and its signature count belongs to the verifier.
    bh = (
        u64(2) + fixture_digest("carrier baseline entry") + u32(9)
        + b"".join(fixture_digest(f"carrier baseline field {i}") for i in range(9))
        + u32(0)
    )
    assert len(bh) == 336
    head = length_prefixed(genesis_record, c, si, se, bh)
    # The first blob's `A` is `tag`, `g`, `c`, `si`, `se`, `bh` (05-contexts.md
    # §5.16.7, "Records larger than one blob"); `R` carries `tag` as its first
    # byte, unprefixed.
    a = length_prefixed(b"\x04", genesis_record, c, si, se, bh)
    record_len = MAX_RECORD_CHUNK_BYTES + 1
    v_fixed = 4 + (8 + 32) + (8 + 32) + 8
    filler = record_len - 1 - len(head) - 4 - v_fixed
    v = (
        u32(3)
        + u32(1) + u32(32) + fixture_digest("carrier governance state")
        + u32(7) + u32(32) + fixture_digest("carrier host assignments")
        + u32(8) + u32(filler) + b"\x6f" * filler
    )
    record = b"\x04" + head + u32(len(v)) + v
    assert len(record) == record_len
    # A record longer than MAX_RECORD_CHUNK_BYTES travels chunked, so k >= 2
    # (§5.16.7 "Records larger than one blob").
    assert record_len > MAX_RECORD_CHUNK_BYTES
    chunks = [record[i : i + MAX_RECORD_CHUNK_BYTES] for i in range(0, record_len, MAX_RECORD_CHUNK_BYTES)]
    assert [len(x) for x in chunks] == [MAX_RECORD_CHUNK_BYTES, 1]
    # Chunks take their own label, so no chunk opens under the EVIDENCE label
    # a reader of the head route tries.
    sealed_chunks = [
        join_key_seal(join_key, "EVIDENCE-CHUNK", genesis_hash, fixture_digest(f"carrier chunk {i} salt"), x)
        for i, x in enumerate(chunks)
    ]
    manifest = u64(record_len) + u32(len(chunks)) + b"".join(sha256(s) for s in sealed_chunks)
    manifest_hash = sha256(b"SCP-RECORD-MANIFEST-V1:", manifest)
    first = b"\x01" + u32(len(a)) + a + manifest
    sealed_first = join_key_seal(
        join_key, "EVIDENCE", genesis_hash, fixture_digest("carrier first blob salt"), first
    )
    emit("vector_120.genesis_record_len", len(genesis_record))
    emit_hex("vector_120.genesis_record", genesis_record)
    emit("vector_120.c_len", len(c))
    emit("vector_120.v_field_8_len", filler)
    emit("vector_120.record_len", record_len)
    emit_hex("vector_120.evidence_hash", sha256(b"SCP-CONTEXT-EVIDENCE-V1:", record))
    emit("vector_120.len_a", len(a))
    emit("vector_120.first_blob_len", len(first))
    emit_hex("vector_120.first_blob_sha256", sha256(first))
    emit_hex("vector_120.manifest", manifest)
    emit_hex("vector_120.manifest_hash", manifest_hash)
    for i, sealed in enumerate(sealed_chunks):
        emit_hex(f"vector_120.chunk_route_{i}", sha256(b"SCP-RECORD-CHUNK-V1:", manifest_hash, u32(i)))
        emit(f"vector_120.sealed_chunk_{i}_len", len(sealed))
        emit_hex(f"vector_120.sealed_chunk_{i}_sha256", sha256(sealed))
    emit("vector_120.sealed_first_blob_len", len(sealed_first))
    emit_hex("vector_120.sealed_first_blob_sha256", sha256(sealed_first))


def submit_ad(kind: int, cls: int, head_position: int, head_entry_digest: bytes,
              sender_seq: int, side: bytes) -> bytes:
    """`ad` (`05-contexts.md` §5.16.5 "Submission"), 99 bytes."""
    ad = (
        b"SCP-SUBMIT-AD-V1:" + u8(kind) + u8(cls) + u64(head_position)
        + head_entry_digest + u64(sender_seq) + sha256(side)
    )
    assert len(ad) == 99
    return ad


def submission_bytes(kind: int, cls: int, genesis_hash: bytes, sender: bytes,
                     leaf_index: int, sender_seq: int, side: bytes, mls: bytes) -> bytes:
    """`submission` (`05-contexts.md` §5.16.5 "Submission")."""
    return (
        u8(1) + u8(kind) + u8(cls) + genesis_hash + sender + u32(leaf_index)
        + u64(sender_seq) + u32(len(side)) + side + u32(len(mls)) + mls
    )


def vector_115_submissions() -> dict:
    """Vector 115's application message and its resubmission, the bytes
    Vector 115 prints and Vector 117's answers name. Returns `genesis_hash`,
    `group_id`, `head_position`, `head_entry_digest`, `ad`, `mls`, `message`
    and `resubmission`."""
    genesis_hash = vector_101_genesis()["genesis_hash"]
    member = identifier_bytes(CTX_MEMBER)
    head_position, head_entry_digest = 2, fixture_digest("submission head entry")
    group_id = sha256(
        b"SCP-MLS-GROUP-ID-V1:",
        genesis_hash,
        bytes.fromhex(genesis_params()["context_metadata_key"]),
    )
    # A kind-0x02 application message by the member operator's leaf 1.
    side = b""
    ad = submit_ad(0x02, 0, head_position, head_entry_digest, 0, side)
    mls = (
        (1).to_bytes(2, "big")
        + (2).to_bytes(2, "big")
        + mls_opaque(group_id)
        + u64(1)
        + b"\x01"
        + mls_opaque(ad)
        + mls_opaque(fixture_digest("submission encrypted sender data"))
        + mls_opaque(sha256(b"SCP test vector submission ciphertext") * 2)
    )
    message = submission_bytes(0x02, 0, genesis_hash, member, 1, 0, side, mls)
    # The admin operator's leaf 0 resubmits that message (kind 0x05).
    admin = identifier_bytes(CTX_ADMIN)
    resubmission = submission_bytes(0x05, 0, genesis_hash, admin, 0, 0, message, b"")
    return {
        "genesis_hash": genesis_hash,
        "group_id": group_id,
        "head_position": head_position,
        "head_entry_digest": head_entry_digest,
        "ad": ad,
        "mls": mls,
        "message": message,
        "resubmission": resubmission,
    }


# ---------------------------------------------------------------------------
# §25.39 Vector 147: join bundle parts (`05-contexts.md` §5.12.3.1). The
# structural metadata is MessagePack in `rmp_serde`'s named form: a struct is
# a map of its fields in order, a unit variant its name, `None` nil.

# The serde variant name of each capability's colon form (`roles.rs`).
CAPABILITY_VARIANTS = {
    "governance:propose": "GovernancePropose",
    "governance:vote": "GovernanceVote",
    "member:invite": "MemberInvite",
    "member:remove": "MemberRemove",
    "messages:read": "MessagesRead",
    "messages:write": "MessagesWrite",
    "metadata:edit": "MetadataEdit",
    "outlet:call:*": "OutletCallAll",
    "outlet:query:*": "OutletQueryAll",
    "role:assign": "RoleAssign",
}

# `MetadataVisibilityPolicy`'s fields, in its definition order.
VISIBILITY_FIELDS = [
    "member_count",
    "context_age",
    "creator_identity",
    "name",
    "description",
    "economic_policy",
    "outlet_interface_count",
    "child_context_info",
]


def parse_operator_set(raw: bytes) -> tuple[int, list[bytes], bytes]:
    """`BE32(operator_threshold) ‖ BE32(n) ‖ n × operator ‖ leaf_operator`."""
    threshold = int.from_bytes(raw[:4], "big")
    count = int.from_bytes(raw[4:8], "big")
    operators = [raw[8 + 32 * i : 40 + 32 * i] for i in range(count)]
    leaf = raw[8 + 32 * count :]
    assert len(leaf) == 32 and operators == sorted(operators)
    return threshold, operators, leaf


def mp_identifiers(identifiers: list[bytes]) -> bytes:
    return mp_array([mp_str(scp_text_form(op)) for op in identifiers])


def vector_147_structural(founding: dict) -> bytes:
    """Vector 111's `StructuralMetadata` (`05-contexts.md` §5.12.3.1): each
    field fixed at genesis from `c`, each governed field from the position-2
    baseline, the genesis operators from the genesis record and the current
    set from the baseline's `operator_set`."""
    c = genesis_params()
    fields = founding["baseline_fields"]
    governance_state = json.loads(fields[1])
    governance_policy = json.loads(fields[2])
    ceiling = json.loads(fields[3])
    assert fields[4] == b"null" and c["roles"] == [] and c["consequence_rules"] == []
    assert c["template_id"] is None and list(c["metadata_visibility"]) == VISIBILITY_FIELDS
    # A `SingleAdmin` policy's public model drops its admin (§5.7).
    assert list(governance_policy) == ["SingleAdmin"]
    g_threshold, g_operators, g_leaf = parse_operator_set(vector_101_genesis()["operator_set"])
    threshold, operators, leaf = parse_operator_set(fields[8])
    allow = b"\xc3" if c["allow_automatic_access_revocation"] else b"\xc2"
    return mp_map(
        [
            ("template_id", mp_none()),
            ("ceiling", mp_array([mp_str(CAPABILITY_VARIANTS[name]) for name in ceiling])),
            ("ceiling_policy", mp_str(c["ceiling_policy"])),
            ("roles", mp_array([])),
            ("governance", mp_str("SingleAdmin")),
            ("ttl_deadline", mp_uint(governance_state["ttl_deadline"])),
            ("promotion_policy", mp_str(c["promotion_policy"])),
            ("memory_scope", mp_str(governance_state["memory_scope"])),
            ("mode", mp_str(c["mode"])),
            (
                "metadata_visibility",
                mp_map([(k, mp_str(c["metadata_visibility"][k])) for k in VISIBILITY_FIELDS]),
            ),
            ("economic_policy", mp_none()),
            ("genesis_operators", mp_identifiers(g_operators)),
            ("operator_threshold", mp_uint(g_threshold)),
            ("leaf_operator", mp_str(scp_text_form(g_leaf))),
            (
                "current_operator_set",
                mp_map(
                    [
                        ("operator_threshold", mp_uint(threshold)),
                        ("operators", mp_identifiers(operators)),
                        ("leaf_operator", mp_str(scp_text_form(leaf))),
                    ]
                ),
            ),
            ("consequence_rules", mp_array([])),
            ("allow_automatic_access_revocation", allow),
        ]
    )


def emit_join_bundle_parts(founding: dict) -> None:
    """Vector 147: the parts of a join bundle whose bytes another
    implementation must match (`05-contexts.md` §5.12.3.1): Vector 111's
    structural metadata, one founding confirmation, and one checkpoint leaf
    with its inclusion proof."""
    section("§25.39 Vector 147 Join bundle parts")
    structural = vector_147_structural(founding)
    emit("vector_147.structural_len", len(structural))
    emit_hex("vector_147.structural", structural)

    _, confirmation = vector_103_confirmation()
    founding_confirmations = u32(1) + confirmation
    assert len(founding_confirmations) == 164
    emit_hex("vector_147.founding_confirmations", founding_confirmations)

    # Vector 124's leaf at index 0 of a two-leaf tree whose second leaf is
    # the 32-byte fixture "vector 147 sibling leaf"; its path is the
    # sibling's leaf hash.
    leaf = vector_124_leaf()
    sibling = fixture_digest("vector 147 sibling leaf")
    root = merkle_root([leaf_hash(leaf), leaf_hash(sibling)])
    assert root == interior_hash(leaf_hash(leaf), leaf_hash(sibling))
    proof = u64(0) + u64(2) + u8(1) + leaf_hash(sibling)
    checkpoint_leaf = u32(len(leaf)) + leaf + proof
    emit_hex("vector_147.sibling_leaf_hash", leaf_hash(sibling))
    emit_hex("vector_147.root", root)
    emit("vector_147.checkpoint_leaf_len", len(checkpoint_leaf))
    emit_hex("vector_147.checkpoint_leaf", checkpoint_leaf)


def emit_submissions() -> None:
    """Vector 115, submissions in Vector 101's context, and Vector 116, a
    subscriber envelope (`05-contexts.md` §5.16.5 "Submission")."""
    section("§25.38 Vectors 115-116 submissions and a subscriber envelope")
    submissions = vector_115_submissions()
    genesis_hash = submissions["genesis_hash"]
    head_position = submissions["head_position"]
    head_entry_digest = submissions["head_entry_digest"]
    emit_hex("vector_115.genesis_hash", genesis_hash)
    emit_hex("vector_115.group_id", submissions["group_id"])

    # --- Vector 115: a kind-0x02 application message by the member operator's leaf 1.
    emit_hex("vector_115.head_entry_digest", head_entry_digest)
    emit_hex("vector_115.message.ad", submissions["ad"])
    mls = submissions["mls"]
    emit("vector_115.message.mls_len", len(mls))
    emit_hex("vector_115.message.mls", mls)
    message = submissions["message"]
    emit("vector_115.message.submission_len", len(message))
    emit_hex("vector_115.message.submission", message)
    emit_hex("vector_115.message.submission_hash", sha256(message))

    # --- Vector 115: the admin operator's leaf 0 resubmits that message (kind 0x05).
    resubmission = submissions["resubmission"]
    emit("vector_115.resubmission.submission_len", len(resubmission))
    emit_hex("vector_115.resubmission.submission", resubmission)
    emit_hex("vector_115.resubmission.refusal_hash", sha256(resubmission))
    emit_hex("vector_115.resubmission.receipt_hash", sha256(message))

    # --- Vector 115: a kind-0x01 Commit's side and ad, class 3, sender_seq 1.
    welcome = b"SCP test vector welcome"
    commit_side = u32(len(welcome)) + welcome + u32(0) + u32(0)
    emit_hex("vector_115.commit.side", commit_side)
    emit_hex("vector_115.commit.side_hash", sha256(commit_side))
    emit_hex(
        "vector_115.commit.ad",
        submit_ad(0x01, 3, head_position, head_entry_digest, 1, commit_side),
    )

    # --- Vector 116: a subscriber envelope signed by the tertiary key.
    subscriber = sha256(b"SCP test vector identifier subscriber")
    key_state_head = fixture_digest("subscriber key state head")
    payload = b"SCP test vector subscriber payload"
    sub_side = b""
    sub_ad = submit_ad(0x02, 0, head_position, head_entry_digest, 0, sub_side)
    digest = sha256(
        b"SCP-SUBSCRIBER-SUBMIT-V1:", genesis_hash, subscriber, key_state_head,
        sub_ad, sha256(payload),
    )
    signature = ecdsa_sign(REF_KEY_3.d, digest)
    assert ecdsa_verify(REF_KEY_3.point, digest, signature)
    envelope = sub_ad + key_state_head + signature + u32(len(payload)) + payload
    emit_hex("vector_116.subscriber", subscriber)
    emit_hex("vector_116.key_state_head", key_state_head)
    emit_hex("vector_116.ad", sub_ad)
    emit_hex("vector_116.subscriber_digest", digest)
    emit_hex("vector_116.signature", signature)
    emit("vector_116.envelope_len", len(envelope))
    emit_hex("vector_116.envelope", envelope)
    submission = submission_bytes(0x02, 0, genesis_hash, subscriber, 0, 0, sub_side, envelope)
    emit_hex("vector_116.submission_hash", sha256(submission))


# The fixture wrapping key of Vector 118's bridged `NodeAddress`.
ADDRESS_WRAP_KEY = keypair_from_seed(REF_SEED_3, b"SCP test vector address wrapping key", "wrap")
ADDRESS_DIRECT_URL = "wss://node.example.com/scp/v1"


def answer_sigs(record_digest: bytes) -> bytes:
    """`BE32(k) ‖ k × record_sig` by both Vector 101 operators over
    `record_digest`, each under its Vector 111 host key at the
    `key_state_head` its assignment names, in ascending operator order."""
    ops = vector_101_operators()
    hosts, _wraps, _assignments = vector_111_assignments()
    order = sorted(ops)
    return u32(len(order)) + b"".join(
        record_sig(record_digest, op, hosts[op], ops[op][2]) for op in order
    )


def emit_reattestation_and_drop_proof() -> None:
    """Vector 123: a head re-attestation of a host-change entry at position 3
    (`05-contexts.md` §5.16.5 "Head re-attestation") and a drop proof built
    from Vector 117's first receipt and Vector 115's submission
    (`09-security-model.md` §9.9.3)."""
    section("§25.37 Vector 123 a head re-attestation and a drop proof")
    genesis_hash = vector_101_genesis()["genesis_hash"]
    ops = vector_101_operators()
    order = sorted(ops)
    admin = identifier_bytes(CTX_ADMIN)
    admin_key, admin_head = ops[admin][1], ops[admin][2]

    # (a) The admin's assignment of a new host pair at `assign_seq` 1.
    host = keypair_from_seed(REF_SEED_3, b"SCP test vector host key admin 2", "host")
    wrap = keypair_from_seed(REF_SEED_3, b"SCP test vector host wrap key admin 2", "wrap")
    assignment_digest = sha256(
        b"SCP-CONTEXT-HOST-ASSIGN-V1:",
        genesis_hash,
        admin,
        u64(1),
        host.compressed,
        wrap.compressed,
        admin_head,
    )
    assignment_signature = ecdsa_sign(admin_key.d, assignment_digest)
    assert ecdsa_verify(admin_key.point, assignment_digest, assignment_signature)
    assignment = (
        admin + u64(1) + host.compressed + wrap.compressed + admin_head + assignment_signature
    )
    assert len(assignment) == 202
    host_change = b"\x02" + assignment
    entry_digest_2 = fixture_digest("founding entry digest 2")
    entry_digest_3 = chain_entry_digest(genesis_hash, 3, host_change, entry_digest_2)
    emit_hex("vector_123.host_key_admin_2", host.compressed)
    emit_hex("vector_123.host_wrap_key_admin_2", wrap.compressed)
    emit_hex("vector_123.assignment_digest", assignment_digest)
    emit_hex("vector_123.host_change_item", host_change)
    emit_hex("vector_123.entry_digest_3", entry_digest_3)
    entries = b""
    for op in order:
        digest = sha256(
            b"SCP-CONTEXT-HEAD-REATTEST-V1:", genesis_hash, u64(3), entry_digest_3, op, ops[op][2]
        )
        signature = ecdsa_sign(ops[op][1].d, digest)
        assert ecdsa_verify(ops[op][1].point, digest, signature)
        emit_hex(f"vector_123.reattest_digest_{ops[op][0]}", digest)
        emit_hex(f"vector_123.reattest_signature_{ops[op][0]}", signature)
        entries += op + ops[op][2] + signature
    reattestation = u64(3) + entry_digest_3 + u32(len(order)) + entries
    assert len(reattestation) == 300
    emit_hex("vector_123.head_reattestation", reattestation)

    # (b) A drop proof: Vector 117's first receipt names Vector 115's
    # message at position 10; the entry at position 10 orders another item.
    submissions = vector_115_submissions()
    s = submissions["message"]
    submission_hash = sha256(s)
    receipt_digest = sha256(b"SCP-CONTEXT-RECEIPT-V2:", genesis_hash, u64(10), submission_hash)
    r = u64(10) + submission_hash + answer_sigs(receipt_digest)
    hosts, _wraps, assignments = vector_111_assignments()
    item_hash = fixture_digest("drop item")
    previous = fixture_digest("drop previous entry")
    digest = sha256(b"SCP-CONTEXT-CHAIN-V2:", genesis_hash, u64(10), item_hash, previous)
    e = (
        genesis_hash
        + u64(10)
        + item_hash
        + previous
        + u32(len(order))
        + b"".join(record_sig(digest, op, hosts[op], ops[op][2]) for op in order)
    )
    core = b"\x02" + u32(len(r)) + r + u32(len(e)) + e + u32(len(s)) + s
    evidence = core + u32(len(order)) + b"".join(assignments[op][1] for op in order)
    emit_hex("vector_123.drop_entry_digest", digest)
    emit("vector_123.drop_entry_len", len(e))
    emit_hex("vector_123.drop_entry_sha256", sha256(e))
    emit("vector_123.drop_evidence_len", len(evidence))
    emit_hex("vector_123.drop_evidence_sha256", sha256(evidence))
    emit("vector_123.drop_evidence_core_len", len(core))
    emit_hex("vector_123.drop_evidence_hash", sha256(b"SCP-CONTEXT-EVIDENCE-V1:", core))


def emitted_hex(label: str) -> bytes:
    """The bytes an earlier `emit_hex` wrote under `label`."""
    prefix = f"{label} = 0x"
    values = [line[len(prefix) :] for line in _LINES if line.startswith(prefix)]
    assert len(values) == 1, label
    return bytes.fromhex(values[0])


def emit_misconduct_attestation() -> None:
    """Vector 140: a context misconduct attestation
    (`07-trust-validation-and-capabilities.md` §7.4.2) by Vector 101's
    member operator, at its genesis key-state head, naming the admin
    operator over Vector 109's equivocation."""
    section("§25.39 Vector 140 a context misconduct attestation")
    genesis_hash = vector_101_genesis()["genesis_hash"]
    ops = vector_101_operators()
    issuer = identifier_bytes(CTX_MEMBER)
    operator = identifier_bytes(CTX_ADMIN)
    issuer_key, issuer_head = ops[issuer][1], ops[issuer][2]
    evidence_hash = emitted_hex("vector_109.evidence_hash")
    issued_at = CONTEXT_CREATED_AT + 86_400
    digest = sha256(
        b"SCP-CONTEXT-MISCONDUCT-V1:",
        issuer,
        issuer_head,
        genesis_hash,
        operator,
        evidence_hash,
        u64(issued_at),
    )
    signature = ecdsa_sign(issuer_key.d, digest)
    assert ecdsa_verify(issuer_key.point, digest, signature)
    attestation = issuer + issuer_head + genesis_hash + operator + evidence_hash + u64(issued_at) + signature
    assert len(attestation) == 232
    emit("vector_140.issued_at", issued_at)
    emit_hex("vector_140.misconduct_digest", digest)
    emit_hex("vector_140.signature", signature)
    emit_hex("vector_140.attestation", attestation)


def emit_answers_and_address_records() -> None:
    """Vector 117, receipts and refusals of Vector 115's submissions, and
    Vector 118, address records under Vector 111's assignments
    (`05-contexts.md` §5.16.5 "Receipt and refusal", "Address record";
    §5.16.7 frames 0x02 and 0x03)."""
    section("§25.38 Vectors 117-118 receipts, refusals and address records")
    submissions = vector_115_submissions()
    genesis_hash = vector_101_genesis()["genesis_hash"]
    assert genesis_hash == submissions["genesis_hash"]
    ops = vector_101_operators()
    order = sorted(ops)
    for op in order:
        emit_hex(f"vector_117.signing_head.{ops[op][0]}", ops[op][2])
    message_hash = sha256(submissions["message"])
    resubmission_hash = sha256(submissions["resubmission"])
    head_position, head_entry_digest = 9, fixture_digest("answer head entry")
    emit_hex("vector_117.head_entry_digest", head_entry_digest)

    def receipt(label: str, position: int, submission_hash: bytes) -> None:
        digest = sha256(b"SCP-CONTEXT-RECEIPT-V2:", genesis_hash, u64(position), submission_hash)
        body = u64(position) + submission_hash + answer_sigs(digest)
        assert len(body) == 8 + 32 + 4 + 2 * 161
        emit_hex(f"vector_117.{label}.receipt_digest", digest)
        emit_hex(f"vector_117.{label}.body", body)

    def refusal(label: str, submission_hash: bytes, reason: int, detail: bytes) -> None:
        tail = (
            submission_hash + u64(head_position) + head_entry_digest
            + reason.to_bytes(2, "big") + u32(len(detail)) + detail
        )
        digest = sha256(b"SCP-CONTEXT-REFUSAL-V2:", genesis_hash, tail)
        body = tail + answer_sigs(digest)
        emit_hex(f"vector_117.{label}.refusal_digest", digest)
        emit_hex(f"vector_117.{label}.body", body)

    receipt("message_receipt", 10, message_hash)
    refusal("message_refusal_11", message_hash, 11, b"")
    refusal("message_refusal_8", message_hash, 8, u64(2))
    # A resubmission's receipt names its inner submission_hash, a refusal of
    # it the resubmission's own.
    receipt("resubmission_receipt", 11, message_hash)
    refusal("resubmission_refusal", resubmission_hash, 11, b"")

    # --- Vector 118: address records at sequence 1 under Vector 111's assignments.
    hosts, _wraps, assignments = vector_111_assignments()
    absent = sha256(b"\x00")
    url = ADDRESS_DIRECT_URL.encode()
    direct = u32(len(url)) + url + u32(32) + absent
    bridge_url = PUSH_BRIDGE_URL.encode()
    target = push_vector_bridge_target(INCEPTION_IDENTIFIER)
    bridged = (
        u32(len(bridge_url)) + bridge_url + u32(65) + target + ADDRESS_WRAP_KEY.compressed
    )
    emit_hex("vector_118.bridge_target", target)
    emit_hex("vector_118.wrapping_key", ADDRESS_WRAP_KEY.compressed)
    sequence = 1
    for label, route in (("direct", direct), ("bridged", bridged)):
        digest = sha256(
            b"SCP-CONTEXT-ADDRESS-V3:",
            genesis_hash,
            u64(sequence),
            u32(len(order)),
            b"".join(assignments[op][0] for op in order),
            u32(len(route)),
            route,
        )
        record = (
            genesis_hash
            + u64(sequence)
            + u32(len(order))
            + b"".join(assignments[op][1] for op in order)
            + u32(len(route))
            + route
            + answer_sigs(digest)
        )
        assert len(record) == 32 + 8 + 4 + 404 + 4 + len(route) + 4 + 322
        emit_hex(f"vector_118.{label}.route_field", route)
        emit_hex(f"vector_118.{label}.address_digest", digest)
        emit_hex(f"vector_118.{label}.record", record)
# --- §25.40 Vectors 142-143: headless copyable next-set backups
# (`09-security-model.md` §9.7.4.1 item 4) ---
#
# Vector 142 is the 3-of-5 Shamir split of a next-set scalar over GF(2^8) and
# Vector 143 its 24-word BIP39 paper backup. Both carry the scalar of §25.2's
# tertiary key, Vector 41's pre-rotation key. The BIP39 English list is the
# in-tree file the Rust codec reads with `include_str!`, so one file serves both
# implementations, and the generator refuses a copy whose SHA-256 differs.
BIP39_ENGLISH_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "crates",
    "scp-platform",
    "src",
    "headless_backup",
    "english.txt",
)
BIP39_ENGLISH_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
SHAMIR_VERSION = 0x01
SHAMIR_REDUCTION = 0x11B


def bip39_english() -> list[str]:
    with open(BIP39_ENGLISH_PATH, "rb") as handle:
        raw = handle.read()
    assert hexs(sha256(raw)) == BIP39_ENGLISH_SHA256, "the BIP39 English list changed"
    words = raw.decode("ascii").split("\n")
    assert words[-1] == "", "the BIP39 English list does not end in a line feed"
    words = words[:-1]
    assert len(words) == 2048 and words == sorted(words), "the BIP39 English list"
    return words


BIP39_WORDS = bip39_english()


def bip39_encode(entropy: bytes) -> str:
    """BIP39: the entropy, then the first len/32 bits of its SHA-256, read as
    11-bit word indices, most significant first."""
    bits = len(entropy) * 8
    assert bits in (128, 256), "bip39_encode: entropy length"
    checksum_bits = bits // 32
    value = (int.from_bytes(entropy, "big") << checksum_bits) | (
        sha256(entropy)[0] >> (8 - checksum_bits)
    )
    count = (bits + checksum_bits) // 11
    return " ".join(
        BIP39_WORDS[(value >> (11 * (count - 1 - i))) & 0x7FF] for i in range(count)
    )


def bip39_decode(words: str) -> bytes:
    """The inverse of `bip39_encode`; raises on an unknown word or a bad checksum."""
    names = words.split()
    count = len(names)
    assert count in (12, 24), "bip39_decode: word count"
    value = 0
    for name in names:
        value = (value << 11) | BIP39_WORDS.index(name)
    checksum_bits = count * 11 // 33
    entropy = (value >> checksum_bits).to_bytes(count * 11 * 32 // 33 // 8, "big")
    assert value & ((1 << checksum_bits) - 1) == sha256(entropy)[0] >> (
        8 - checksum_bits
    ), "bip39_decode: checksum"
    return entropy


def check_bip39_against_trezor() -> None:
    # The 12-word and 24-word English cases of the Trezor reference vectors,
    # https://github.com/trezor/python-mnemonic/blob/master/vectors.json.
    cases = (
        ("00" * 16, "abandon " * 11 + "about"),
        ("7f" * 16, "legal winner thank year wave sausage worth useful legal winner thank yellow"),
        ("80" * 16, "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"),
        ("ff" * 16, "zoo " * 11 + "wrong"),
        ("00" * 32, "abandon " * 23 + "art"),
        ("7f" * 32, "legal winner thank year wave sausage worth useful " * 2
         + "legal winner thank year wave sausage worth title"),
        ("80" * 32, "letter advice cage absurd amount doctor acoustic avoid " * 2
         + "letter advice cage absurd amount doctor acoustic bless"),
        ("ff" * 32, "zoo " * 23 + "vote"),
        ("9e885d952ad362caeb4efe34a8e91bd2",
         "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic"),
        ("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
         "hamster diagram private dutch cause delay private meat slide toddler razor "
         "book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length"),
        ("f30f8c1da665478f49b001d94c5fc452",
         "vessel ladder alter error federal sibling chat ability sun glass valve picture"),
        ("f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
         "void come effort suffer camp survey warrior heavy shoot primary clutch crush "
         "open amazing screen patrol group space point ten exist slush involve unfold"),
    )
    for entropy_hex, words in cases:
        entropy = bytes.fromhex(entropy_hex)
        assert bip39_encode(entropy) == words, f"Trezor BIP39 {entropy_hex}"
        assert bip39_decode(words) == entropy, f"Trezor BIP39 decode {entropy_hex}"


def gf256_mul(a: int, b: int) -> int:
    """GF(2^8) multiplication under 0x11B, shift-and-add."""
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        a <<= 1
        if a & 0x100:
            a ^= SHAMIR_REDUCTION
        b >>= 1
    return product


def gf256_inv(a: int) -> int:
    assert a != 0, "gf256_inv(0)"
    result = 1
    for _ in range(254):
        result = gf256_mul(result, a)
    return result


def check_gf256() -> None:
    # FIPS 197 §4.2: {57} • {83} = {c1} and {57} • {13} = {fe} under 0x11B.
    assert gf256_mul(0x57, 0x83) == 0xC1, "GF(2^8) {57}.{83}"
    assert gf256_mul(0x57, 0x13) == 0xFE, "GF(2^8) {57}.{13}"
    for a in range(1, 256):
        assert gf256_mul(a, gf256_inv(a)) == 1, f"GF(2^8) inverse of {a:#04x}"


def shamir_split_with(secret: bytes, coefficients: bytes) -> list[bytes]:
    """Five 34-byte shares: byte i of the secret is the constant term of
    s_i + a1_i·x + a2_i·x^2, a1 = coefficients[0..32], a2 = coefficients[32..64]."""
    assert len(secret) == 32 and len(coefficients) == 64, "shamir_split_with"
    shares = []
    for x in range(1, 6):
        x2 = gf256_mul(x, x)
        y = bytes(
            secret[i] ^ gf256_mul(coefficients[i], x) ^ gf256_mul(coefficients[32 + i], x2)
            for i in range(32)
        )
        shares.append(bytes([SHAMIR_VERSION, x]) + y)
    return shares


def shamir_combine(shares: list[bytes]) -> bytes:
    """Lagrange interpolation at 0 over three shares."""
    assert len(shares) == 3, "shamir_combine: three shares"
    xs = [share[1] for share in shares]
    assert all(share[0] == SHAMIR_VERSION for share in shares), "shamir_combine: version"
    assert all(1 <= x <= 5 for x in xs) and len(set(xs)) == 3, "shamir_combine: x"
    weights = []
    for j, xj in enumerate(xs):
        weight = 1
        for m, xm in enumerate(xs):
            if m != j:
                weight = gf256_mul(weight, gf256_mul(xm, gf256_inv(xm ^ xj)))
        weights.append(weight)
    secret = bytearray(32)
    for share, weight in zip(shares, weights):
        for i in range(32):
            secret[i] ^= gf256_mul(share[2 + i], weight)
    return bytes(secret)


def fixture_bytes(label: str) -> bytes:
    """SHA-256 of `"SCP test vector "` followed by the label, as §25.38 states."""
    return sha256(b"SCP test vector " + label.encode())


# --- Argon2id (RFC 9106) through the `cryptography` package. ---

ARGON2_MEMORY_KIB = 65536
ARGON2_ITERATIONS = 3
ARGON2_LANES = 1
NEXT_SET_BACKUP_VERSION = 0x01
NEXT_SET_BACKUP_AAD_PREFIX = b"SCP-NEXT-SET-BACKUP-V1:"


def _argon2id_class():
    """The `cryptography` package's Argon2id, or an exit naming the package."""
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    except ImportError as exc:
        raise SystemExit(
            "gen-test-vectors-p256.py: Vector 141 derives its Argon2id key through the "
            "`cryptography` package, which does not import; install it "
            "(.github/requirements/python-test.txt pins it). No vector was printed."
        ) from exc
    return Argon2id


def argon2id(
    password: bytes,
    salt: bytes,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    iterations: int = ARGON2_ITERATIONS,
    lanes: int = ARGON2_LANES,
    secret: bytes | None = None,
    ad: bytes | None = None,
) -> bytes:
    """Argon2id v0x13, a 32-byte tag; the defaults are the §17.8 parameters."""
    return _argon2id_class()(
        salt=salt,
        length=32,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_kib,
        ad=ad,
        secret=secret,
    ).derive(password)


def check_argon2id_rfc9106() -> None:
    """RFC 9106 §5.3, the Argon2id test vector."""
    tag = argon2id(
        b"\x01" * 32,
        b"\x02" * 16,
        memory_kib=32,
        iterations=3,
        lanes=4,
        secret=b"\x03" * 8,
        ad=b"\x04" * 12,
    )
    expected = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    assert tag.hex() == expected, "Argon2id: RFC 9106 §5.3"


def next_set_backup_seal(
    scalar: bytes, passphrase: str, salt: bytes, nonce: bytes, commitment: bytes
) -> tuple[bytes, bytes, bytes]:
    """`09-security-model.md` §9.7.4.1 item 4, the encrypted offline backup:
    the NFKD passphrase bytes, the Argon2id key, and the 77-byte backup."""
    password = unicodedata.normalize("NFKD", passphrase).encode("utf-8")
    assert password, "next_set_backup_seal: empty passphrase"
    key = argon2id(password, salt)
    aad = NEXT_SET_BACKUP_AAD_PREFIX + bytes([NEXT_SET_BACKUP_VERSION]) + commitment
    sealed = aes_gcm_encrypt(key, nonce, scalar, aad)
    backup = bytes([NEXT_SET_BACKUP_VERSION]) + salt + nonce + sealed
    assert len(backup) == 77, "next_set_backup_seal: length"
    assert aes_gcm_decrypt(key, nonce, sealed, aad) == scalar, "next_set_backup_seal: open"
    return password, key, backup


def emit_headless_backups() -> None:
    section("§25.40 Vectors 141-143 headless copyable next-set backups")
    scalar = REF_KEY_3.private_bytes
    commitment = sha256(PREROTATION_SEPARATOR + REF_KEY_3.compressed)
    emit_hex("vector_142.scalar", scalar)
    emit_hex("vector_142.commitment", commitment)

    # --- Vector 141: the encrypted offline backup. ---
    salt = fixture_bytes("next-set backup salt")[:16]
    nonce = fixture_bytes("next-set backup nonce")[:12]
    nfc = "caf\u00e9"
    nfd = "cafe\u0301"
    assert nfc != nfd, "vector_141: the two forms differ"
    password, key, backup = next_set_backup_seal(scalar, nfc, salt, nonce, commitment)
    assert next_set_backup_seal(scalar, nfd, salt, nonce, commitment) == (
        password,
        key,
        backup,
    ), "vector_141: NFC and NFD derive one key"
    aad = NEXT_SET_BACKUP_AAD_PREFIX + bytes([NEXT_SET_BACKUP_VERSION]) + commitment
    other = NEXT_SET_BACKUP_AAD_PREFIX + bytes([NEXT_SET_BACKUP_VERSION]) + bytes(32)
    assert aes_gcm_decrypt(key, nonce, backup[29:], other) is None, "vector_141: aad binds"
    emit_hex("vector_141.salt", salt)
    emit_hex("vector_141.nonce", nonce)
    emit_hex("vector_141.passphrase_nfc_utf8", nfc.encode("utf-8"))
    emit_hex("vector_141.passphrase_nfd_utf8", nfd.encode("utf-8"))
    emit_hex("vector_141.passphrase_nfkd_utf8", password)
    emit_hex("vector_141.associated_data", aad)
    emit_hex("vector_141.key", key)
    emit_hex("vector_141.backup", backup)
    entropy = fixture_bytes("generated passphrase")[:16]
    generated = bip39_encode(entropy)
    assert len(generated.split(" ")) == 12, "vector_141: 12 words"
    emit_hex("vector_141.generated_entropy", entropy)
    emit("vector_141.generated_passphrase", generated)

    # --- Vector 142: the 3-of-5 Shamir split. ---
    coefficients = fixture_bytes("Shamir a1") + fixture_bytes("Shamir a2")
    shares = shamir_split_with(scalar, coefficients)
    emit_hex("vector_142.coefficients", coefficients)
    for x, share in enumerate(shares, start=1):
        emit_hex(f"vector_142.share_{x}", share)
    for first in range(5):
        for second in range(first + 1, 5):
            for third in range(second + 1, 5):
                trio = [shares[first], shares[second], shares[third]]
                assert shamir_combine(trio) == scalar, f"vector_142: {first} {second} {third}"
                assert shamir_combine(trio[::-1]) == scalar, "vector_142: order"
    emit_hex("vector_142.combined_from_2_4_5", shamir_combine([shares[1], shares[3], shares[4]]))

    # --- Vector 143: the 24-word paper backup. ---
    words = bip39_encode(scalar)
    assert len(words.split(" ")) == 24 and bip39_decode(words) == scalar, "vector_143"
    emit("vector_143.words", words)
    emit_hex("vector_143.checksum", sha256(scalar)[:1])
    emit_hex("vector_143.word_list_sha256", bytes.fromhex(BIP39_ENGLISH_SHA256))


def emit_head_route_records(close: dict) -> None:
    """Vector 121: a head record carrying Vector 112's position-3 chain entry,
    and a divergence post of that entry, each sealed as `0x00 ‖ R` under its
    head-route label (`05-contexts.md` §5.16.7, "Heads", "Divergence post",
    "Join-time key")."""
    section("§25.39 Vector 121 A head record and a divergence post")
    genesis_hash = vector_101_genesis()["genesis_hash"]
    assert close["genesis_hash"] == genesis_hash
    join_key = fixture_digest("join key")
    entry, entry_digest_3 = close["entry"], close["entry_digest_3"]
    assert len(entry) == 430
    # The entry names position 3 and hashes to the digest the head names.
    assert entry[32:40] == u64(3)
    assert sha256(b"SCP-CONTEXT-CHAIN-V2:", entry[:104]) == entry_digest_3
    member = identifier_bytes(CTX_MEMBER)
    role, member_key, key_state_head, _ = vector_101_operators()[member]
    assert role == "member" and key_state_head == fixture_digest("member genesis head")
    position, last_sent_sequence, leaf_index = 3, 7, 1
    head_digest = sha256(
        b"SCP-CONTEXT-HEAD-V1:",
        genesis_hash,
        u64(position),
        entry_digest_3,
        u64(last_sent_sequence),
        member,
        u32(leaf_index),
        key_state_head,
    )
    signature = ecdsa_sign(member_key.d, head_digest)
    assert ecdsa_verify(member_key.point, head_digest, signature)
    record = (
        u64(position)
        + entry_digest_3
        + u64(last_sent_sequence)
        + member
        + u32(leaf_index)
        + key_state_head
        + signature
        + u32(len(entry))
        + entry
    )
    assert len(record) == 180 + 4 + 430
    head_salt = fixture_digest("head record seal salt")
    head_sealed = join_key_seal(join_key, "HEAD", genesis_hash, head_salt, b"\x00" + record)
    assert len(head_sealed) == 32 + 1 + len(record) + 16
    divergence = u32(len(entry)) + entry
    assert len(divergence) == 434
    divergence_salt = fixture_digest("divergence post seal salt")
    divergence_sealed = join_key_seal(
        join_key, "DIVERGENCE", genesis_hash, divergence_salt, b"\x00" + divergence
    )
    emit_hex("vector_121.head_digest", head_digest)
    emit_hex("vector_121.signature", signature)
    emit("vector_121.head_record_len", len(record))
    emit_hex("vector_121.head_record", record)
    emit("vector_121.head_sealed_len", len(head_sealed))
    emit_hex("vector_121.head_sealed", head_sealed)
    emit("vector_121.divergence_sealed_len", len(divergence_sealed))
    emit_hex("vector_121.divergence_sealed", divergence_sealed)


def context_item_hash(item: bytes) -> bytes:
    """The `item_hash` of a context record (kind 0x11), `05-contexts.md`
    §5.16.5."""
    return sha256(b"SCP-CONTEXT-ITEM-V1:", b"\x11", item)


def chain_entry_digest(genesis_hash: bytes, position: int, item: bytes, previous: bytes) -> bytes:
    """The `entry_digest` of the entry at `position` that orders the
    context record `item` after the entry whose digest is `previous`."""
    return sha256(
        b"SCP-CONTEXT-CHAIN-V2:", genesis_hash, u64(position), context_item_hash(item), previous
    )


def phase_record(
    saga_id: bytes,
    phase: int,
    from_genesis_hash: bytes,
    to_genesis_hash: bytes,
    from_position: int,
    from_entry_digest: bytes,
    previous_phase_digest: bytes,
    payload: bytes,
) -> tuple[bytes, bytes]:
    """A phase record item `0x05 ‖ phase_body` and its `phase_digest`
    (`05-contexts.md` §5.16.3)."""
    body = (
        saga_id
        + u8(phase)
        + to_genesis_hash
        + u64(from_position)
        + from_entry_digest
        + previous_phase_digest
        + u32(len(payload))
        + payload
    )
    assert len(body) == 141 + len(payload)
    digest = sha256(
        b"SCP-SAGA-PHASE-V1:",
        saga_id,
        u8(phase),
        from_genesis_hash,
        to_genesis_hash,
        u64(from_position),
        from_entry_digest,
        previous_phase_digest,
        sha256(payload),
    )
    return b"\x05" + body, digest


def emit_context_records(founding: dict) -> None:
    """Vector 122: the context records of Vector 111's context, kind 0x11
    (`05-contexts.md` §5.16.3), and the move record's digest (§5.16.2)."""
    section("§25.39 Vector 122 Context records")
    genesis_hash = vector_101_genesis()["genesis_hash"]
    assert founding["genesis_hash"] == genesis_hash
    (member_digest, member), (admin_digest, admin) = founding["assignments"]
    assert member[:32] < admin[:32]
    all_assignments = member + admin
    si = founding["si"]
    assert si == b"\x01" + u32(2) + all_assignments
    emit("vector_122.start_item_len", len(si))
    emit_hex("vector_122.start_item", si)
    emit_hex("vector_122.start_item_hash", context_item_hash(si))
    host_change = b"\x02" + member
    assert len(host_change) == 203
    emit_hex("vector_122.host_change_item", host_change)
    emit_hex("vector_122.host_change_item_hash", context_item_hash(host_change))
    move = b"\x03" + u32(2) + all_assignments
    move_digest = sha256(
        b"SCP-CONTEXT-MOVE-RECORD-V1:", genesis_hash, u64(3), u32(2), member_digest, admin_digest
    )
    emit_hex("vector_122.move_item_hash", context_item_hash(move))
    emit_hex("vector_122.move_record_digest", move_digest)

    # One saga from Vector 111's context (a) to a peer (b) through all four
    # phases of a commit, then a second saga that a aborts after its own
    # Prepare. Each sender names the entry before its phase record; the
    # first entry of each chain is a fixture, and each later one is the
    # entry that orders the sender's previous phase record.
    peer = fixture_digest("vector 122 peer genesis")
    saga, abort_saga = fixture_digest("vector 122 saga id"), fixture_digest("vector 122 abort saga id")
    envelope = fixture_digest("vector 122 invocation envelope")
    receipt = fixture_digest("vector 122 receipt")
    a_entry = (10, fixture_digest("vector 122 entry digest 10"))
    b_entry = (20, fixture_digest("vector 122 peer entry digest 20"))
    steps = [
        ("prepare", saga, 0x01, "a", envelope, bytes(32)),
        ("prepared", saga, 0x02, "b", b"", None),
        ("commit", saga, 0x03, "a", b"", None),
        ("committed", saga, 0x04, "b", receipt, None),
        ("abort_prepare", abort_saga, 0x01, "a", envelope, bytes(32)),
        ("abort", abort_saga, 0x05, "a", u16(1), None),
    ]
    entries = {"a": a_entry, "b": b_entry}
    genesis = {"a": genesis_hash, "b": peer}
    previous = bytes(32)
    for name, saga_id, phase, sender, payload, first in steps:
        receiver = "b" if sender == "a" else "a"
        if first is not None:
            previous = first
        position, entry_digest = entries[sender]
        item, digest = phase_record(
            saga_id, phase, genesis[sender], genesis[receiver], position, entry_digest, previous, payload
        )
        emit_hex(f"vector_122.phase_{name}_item", item)
        emit_hex(f"vector_122.phase_{name}_digest", digest)
        entries[sender] = (
            position + 1,
            chain_entry_digest(genesis[sender], position + 1, item, entry_digest),
        )
        previous = digest

    # Vector 111's signed baseline at position 2, printed in full, with the
    # SHA-256 of each of its nine fields and the `item_hash` of its 0x04
    # record, whose body is the frame up to `BE32(k)`.
    fields = founding["baseline_fields"]
    frame = founding["baseline_frame"]
    names = [
        "genesis_record", "governance_state", "governance_policy", "capability_ceiling",
        "economic_policy", "key_positions", "open_proposals", "host_assignments", "operator_set",
    ]
    assert len(fields) == len(names) == 9
    body = u64(2) + fixture_digest("founding entry digest 2") + u32(9)
    body += b"".join(u32(len(f)) + f for f in fields)
    assert frame[: len(body)] == body and frame[len(body) : len(body) + 4] == u32(2)
    assert fields[7] == u32(2) + all_assignments
    assert founding["baseline_digest"] == sha256(
        b"SCP-CONTEXT-BASELINE-V2:", genesis_hash, u64(2),
        fixture_digest("founding entry digest 2"), u32(9), *[sha256(f) for f in fields],
    )
    emit("vector_122.baseline_frame_len", len(frame))
    emit("vector_122.baseline_body_len", len(body))
    emit_hex("vector_122.baseline_frame", frame)
    for name, field in zip(names, fields):
        emit_hex(f"vector_122.baseline_field_{name}_sha256", sha256(field))
    emit_hex("vector_122.baseline_item_hash", context_item_hash(b"\x04" + body))


# ---------------------------------------------------------------------------
# §25.41 Broadcast envelope and key-destruction signatures (§9.5.2)
# ---------------------------------------------------------------------------

VECTOR_148_CONTEXT = "ctx:broadcast-vector"
VECTOR_148_NONCE = bytes(range(12))
# 24 bytes of ciphertext and a 16-byte tag, as `encrypted_content` carries
# them; the preimage binds only their SHA-256.
VECTOR_148_ENCRYPTED_CONTENT = bytes(range(0x20, 0x48))
VECTOR_149_KEY_STATE_HEAD = sha256(b"SCP test vector key_state_head")
VECTOR_149_PLATFORM = "android-keystore"
VECTOR_149_ATTESTATION_DATA = b"\xcd" * 16


def emit_broadcast_and_key_destruction() -> None:
    """Vector 148: the ten-field `"SCP-BROADCAST-ENVELOPE-V1:"` preimage,
    with `signing_key_id` (`#active`) in the preimage only and the bare
    absent provenance sentinel. Vector 149: the six-field
    `"SCP-KEY-DESTRUCTION-V1:"` preimage, with and without a platform
    attestation proof."""
    section("§25.41 Vector 148 Broadcast envelope signature")
    content_hash = sha256(VECTOR_148_ENCRYPTED_CONTENT)
    emit_hex("vector_148.encrypted_content", VECTOR_148_ENCRYPTED_CONTENT)
    emit_hex("vector_148.content_hash", content_hash)
    sign_and_emit(
        "vector_148",
        canonical_preimage(
            "SCP-BROADCAST-ENVELOPE-V1:",
            u16(0x0100),
            var_field(VECTOR_148_CONTEXT),
            var_field(ID_ISSUER),
            var_field("#active"),
            u64(7),
            u64(2),
            u64(1_700_000_000_000),
            fixed_field(VECTOR_148_NONCE),
            fixed_field(content_hash),
            absent_fixed(),
        ),
    )

    section("§25.41 Vector 149 Key-destruction signature")
    platform = (
        u32(len(VECTOR_149_PLATFORM))
        + VECTOR_149_PLATFORM.encode()
        + VECTOR_149_ATTESTATION_DATA
    )
    emit_hex("vector_149.key_state_head", VECTOR_149_KEY_STATE_HEAD)
    sign_and_emit(
        "vector_149",
        canonical_preimage(
            "SCP-KEY-DESTRUCTION-V1:",
            var_field("ctx:destroyed"),
            var_field(ID_SUBJECT),
            u64(1_700_000_000),
            fixed_field(VECTOR_149_KEY_STATE_HEAD),
            u8(0x01),
            var_field(platform),
        ),
    )
    sign_and_emit(
        "vector_149.absent",
        canonical_preimage(
            "SCP-KEY-DESTRUCTION-V1:",
            var_field("ctx:destroyed"),
            var_field(ID_SUBJECT),
            u64(1_700_000_000),
            fixed_field(VECTOR_149_KEY_STATE_HEAD),
            u8(0x00),
            absent_var(),
        ),
    )


VECTOR_151_CONTEXT = "ctx:broadcast-vector"
VECTOR_151_DROP_EVENT = sha256(b"SCP test vector drop_event")


def emit_broadcast_epoch_advance() -> None:
    """Vectors 151 and 152: the six-field `"SCP-BROADCAST-EPOCH-ADVANCE-V1:"`
    preimage (`05-contexts.md` §5.14.8), with a `drop_event` (the advance at
    an identity-key rotation) and without one, whose absent form is the bare
    sentinel, the present form being a fixed 32 bytes (§9.5.1)."""
    section("§25.42 Vector 151 BroadcastEpochAdvance at a rotation")
    head = canonical_preimage(
        "SCP-BROADCAST-EPOCH-ADVANCE-V1:",
        var_field(VECTOR_151_CONTEXT),
        var_field(ID_ISSUER),
        u64(3),
        u64(5),
        u64(41),
    )
    emit_hex("vector_151.drop_event", VECTOR_151_DROP_EVENT)
    sign_and_emit("vector_151", head + fixed_field(VECTOR_151_DROP_EVENT))
    section("§25.42 Vector 152 BroadcastEpochAdvance without a drop event")
    sign_and_emit("vector_152", head + absent_fixed())


# Vector 153's published fields, RFC 10073 Appendix E: the entry
# "tcId": "id-MLDSA87-ECDSA-P384-SHA512" of lamps-wg/draft-composite-sigs
# commit f0627ab, src/testvectors.json, whose SHA-256 is VECTOR_153_SOURCE_SHA256.
# Each value is the JSON field's base64 as published; `emit_post_quantum` pins
# each by its SHA-256 before it uses it.
VECTOR_153_SOURCE_SHA256 = (
    "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0"
)
VECTOR_153_PUBLISHED = {
    "m": (
        "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZy4="
    ),
    "ctx": (
        "VGhlIGxldGhhcmdpYywgY29sb3JsZXNzIGRvZyBzYXQgYmVuZWF0aCB0aGUgZW5l"
        "cmdldGljLCBzdGF0aW9uYXJ5IGZveC4="
    ),
    "pk": (
        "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"
        "6w=="
    ),
    "sk": (
        "yCBUZVCkA6UiJYJdYS8gXsRQEnbPGZbvvVQWeWE9UoMwPgIBAQQwSCmFoWj68Zr/"
        "KCGPh/W9yQwiv0/Sa0HIqKhYdA0S5Nt4Kg+FjcZGjUJNK3aSxtGPoAcGBSuBBAAi"
    ),
    "s": (
        "x8ta9TIW7+Abwj8OIpW6c2JCg7ad/oBYMDimauy/0v0Qu9VZQMWWC9XIGMrU2Q9r"
        "fNlnTXgUHxrJPBySz2YTTBprC1Gwn25nXSwPUD2IHhFeKo/AGOcNixUErPc5Gsd7"
        "2ilg4pT4WXRzYIFJfLeTAQjY73jLw67Z2tIixJ1zJ4B6VY4mr25Qff9zTghXntuG"
        "IcI/HUiJtYMNqFfEoceeXLgLVo3ZfW/JK3M/rZvZLxpiK+EhEuLT9tlM10J49V3S"
        "ekG7kH1G56T2k5PN7ANveQWAROhe5jV9jTnXo5jBBEhpEmiN8rLvwpWJP3fAHbEc"
        "Qko/Jlv4BasXEUxqw7Ksja1PVFzMRrezKOS8d67MV4jIlQgzpmbb4Wy7Kzp6CG/E"
        "wuNkYhxbg02FGOa8c5Cz30wg0JTodZPTCOk1abLUT83tV3sXtm/pua+smeV7A1xL"
        "oyx5NRulAjRmgznevGemp8D5gIR3l9eiL0dmD9vqDZdxor8leUEXKNILFxPptR1V"
        "vD36HzYSKjtKdV4evIPrBTdoT/Vh6Bou0G7c9OgATbsNqUCveeG83koMGAAwyijl"
        "/QJtEgG1psihoOAhOuU9L52T++K7ReNChQyoNkkpOYHo8Cr/rAsV/TeTUvIlNhZ5"
        "Q/sYDPBaS03fsIZCrp9nhAXMTBE43braB7FovWyS7XbjeZi954AmwwL38HO7h4mk"
        "7Tb5XDaQic93nohBOLrUwzZo/GYNBEDNwNxh6sd71WV9+dSMgQJj5xPUAshQ1ord"
        "ryZE2wsyWegIOLf6hybZrJ7jYTuBVg+Ee2XUB8IyRw8vXn7R9D+fP1klUsrz5rQH"
        "f2VvXvpCKQPiPwJBl29iZLQmezQUA85QG+dMht8kB2/3PbO3o/nqqW/IQQQfVNYs"
        "y8zzYZdhuT2rwY5grmIQSR/6B5F62dQ2O/CLGx9RC0OpQzLPdxqWCm/uNfofH3R7"
        "wmbmu8EFIrLeicZMA5NJ7YfaZhpXqxFNUnEKQ5FDwVTILPB+4RL2AaNPBRltb2TW"
        "aQjIYCj7CbCPwSOhJoKF+f/hnOSJSLI+KgULEpbnkCy3FFRqZhYzERCVujrRHic4"
        "fqlR3D9qGPuf2bhwq+woNAI7hAhK42AKhMx/BCewC9G12av4SUKiT4IX5YwS3r0s"
        "G/7KpvunIhRuuSuFaQjdfAngR3bL6re6dMdUnM0bZrsE++2P+MU3W+kpzEa3zjs2"
        "YCdPaa4dR08T3ky64sHkYTM1qUV1HBoOI+gFVwGgV9gPsiUBwG8xll7VcbwcSeXc"
        "C//Xf2pCLEJFLyJjvyUynetJk/z6j6II+Ge0Yl8T5dQaxK7qyIQC1NANYpYT/Ht5"
        "8uTO0MEHHaEWcBZTD8uHNuTvIVh7Xe8m1GGQIuGLtKHCLrltrSzvduT0hrZP3KaI"
        "fwugmJlZ4bMO0OnpN4DkXQU0e5gRMDtf1K57dhPXW93//qkI5DJ37I6r3xwSb/gZ"
        "QP0WsHRGjU9pIgA2ZWEMzV4WJo0RjdRzRmptzvitFnTHEnnLzUu+6wGtCXS4zSuD"
        "+SSVt5h75hA2ml0xLLJG2clbcADEMxpFZKov5xNzad/ep71FS+axtM8hRktudNSw"
        "H/nQkTfzNCY7CFLpuDPqKmLSqb8ajtJGtTNEShU4hODmIq52IYHBXQbVEvFDDb9d"
        "XdV7GKMzmYlWuFF/Lrw43R+S7lO828tuzviJfD4j0t3MqCofPyqr3Zj1Jzhi5Al7"
        "4OgqUfiZTsQOj1jdElaIfSHRRro0I8ELpVsuMpdM+t/+CXQq218+dOrT/lTgCKpT"
        "pwalPnRTFLpGFt6LzG3HmAekpH05WBKn9gV2p3w6TmHnUEEwP6GBMj9NsFITxQWc"
        "2Y22jFv3b1G/WQNlmZHfT9HYd2Zpk8O0hmy+LQN8bWqHurlsvZVPjNd3K2/QHHOq"
        "eZe1dzaLzVwe77HqHEwDHcgKCBNNfvKcx5wJuTT8LyObBQ0NBJkPg3QAx2/GLtHp"
        "KLNPlnWNewCRLwMMWqs1Nja9wljW7RKQzrd/7WewfWrE4LAqlNumAED+pbmXLf2R"
        "EepIULC++AjsYC9G7AWOnzPQfrQYwgwYckoEy6RoeJZevw+4itJXgzKZTP0WLn0a"
        "1Y/cxMezRJXoQh7V/oYP6tIb7t2U2lMlilJHnAwGqykzTszEiX2o02MAV7dunjoW"
        "QODvzDXrRgU8o8CZwccp8SFP+PMN4zYryeIY8yb8g36l8VC8M9kBoNdc+jhGIGAz"
        "SMjRBqrXPAQITjRQ95YkQwdWXibxcKn7Zl9MQJ+GOzRZSqZYMKYBCVCGbJU6KMzM"
        "ZMnCfY37/T4a4v/sOHI4CqBLUHUub43tgMlsdYgbQEVIL7jwc2fS7dX3Gr17mSLo"
        "AExi9D37d9NODJEozVrhVhpZRlHccEpFrRCrIIzDzXrK6PWRpeZK0+aoj77F6/lc"
        "lk7mEkPVKRIEqsGp/mtpbKxpOK/v/mNVwsN+lUMevjJLBwqooGAXW9XlWNYuod9/"
        "LYSk6x4NlYcfFWlqQ1+QprZALwbpGnqJZAqXq1qGeGDoe9U41PHz4t3JycbZAFTG"
        "A4DNO8fDYecQnP4suYtVJi/EgODZuTFHMd+RaadUXvXslXBn46llhehDUF55jzBu"
        "/Nf93sK8WsFw3q1+JfezwspwMwwcRhpXRVqh3iDDMlCNvI5al+VoiydTks9BcaxL"
        "zRAe6C2uN1jeyevr+3IRstNBlFmG+MT8MURZIBxkxZ76IwyKXA25IpeksMxp7XWh"
        "9P2OnsL2+/Psmn1HFvj3lrhfRXkdmeYf27OPxUIs9sGtHv6L2UuwUOEC80goI1LU"
        "qx1XIJvLU5oz/LzybXuT27QNH3aDo4Y4ABGY7o1i3ADHj3kaMGqTNZJz2NehdG37"
        "2Z05QyEjLcP+xYSkqIhRTFwoIjQJ4shTxvdJLKfc7KkNsFHwD3MN7oLEhlQ98vAS"
        "jowYacyCurLbCcF2iHWkNLsu4fFBsyB4XpOyb3DJaZqMaOzp2qCkkAOT32yiu+6m"
        "5NPslKTmjqqHcX+8EJ0vueQC/CHW1dtBzY14WQSRFn1mm/8eJy3Ekzo7bdJgJeO4"
        "X4KQpgWZ3oSyek3KGrdJNSz5JUAeYR6c0e3d5l5x2O69GrW7nZglcDk02wKqOaJU"
        "an6Ty6NXoOk5Qhq1/0jQPl96kBMU/aFnkGUSl2cESDtHc/FJELxBNElYwqeOX76z"
        "KBB5f//DtvvOh1O/yKMXYX9LO9eD3xFNMstD/pxr5DQnjxbYeHHwPc9MfyvhQcfX"
        "s5cjepehbdLq7WxgLqEhp57ZLPE4QQbjQiqNII2jHh+Vr7xycJ1iYaIrtwrY24TM"
        "8d9aXbIu8OLRRgp63wLagwDqsQLRQj0ngoWdNuNmSM0gOy2b0s/RESH5H+CAf7cl"
        "1xXojuupb5twH6vkDk4L0rLCForbeVwUKs24F4k2ZjlmtQX13WNsRgkDvvoOKljw"
        "OitnjoXNk5XhPQoJ03LTJvTRe+Qnb6VBKsCKHfiyHDX7AfrQLI5vKVEPc0qCcOC7"
        "e3MwkoSdX0tp7NDfN0tflMJnf46j/P6BEEgiIIc05r+o0cDubXxUS8U9rzBMLlCI"
        "Ivn2FKIHnRQyWHTJ5PTX0ZnsJ7NPrTDJRl9UpFjKHHLQO9RHiLM/sDi94EWxQ8x5"
        "i2sP21c3ogId0gzDwA7eg+zXdGrwXRyvxg6CA/CqhBMgcyjdT+MY8TAGOLa3Ylil"
        "HcYaQ9Ab/N1n84DYhkmE0hERENxCIrPNZIrIzoMfh9Z9BdhW8T46OozFOQzn+H7d"
        "gPYwYhfFjOSFL2ypeYu7Vw2IL8MG4JTMTg7b1b1+HlGjOrYtaSSi9jqRdKw4nQge"
        "Udh7cUGCAWTzToDJfxKPCgSq4Mo+hVF5DYrdYiJBuTYHkTepONB1Am76SHq8D87z"
        "SJbdjqCSf3ph9s7TqOSEjgcvZBvJ7smsl4gNY5Ivazp3MaguJ/Bv7Gfr4iXOF1MD"
        "Y5d/9ALc3SPDg9lIs+2PKrWDHFB/Uf+Jk5/EcS8nrkCmhaJoGiOUEqGXTm3e13Ki"
        "an+xAT8uM5OPGjkKulzIwWJ7mtB3oxrdoE/cnffv81EJJvSAPuGlVvfjZ/wm0E/2"
        "J5nd8VnuXQs0uaPLZWgc5nrk/bDkEP+/IDTxCGzMQD5hUtcLmM7FOjeCCilh9LVR"
        "bMrdC1rCppAmGSx27NCH/jdwcnFmYA6XWRMpBG2hsUh5ED311McczON+phMP8IPN"
        "8JxbhpNQhON1/3eWLIUa6XzwNciES458e1vaLTmVPSxk5SJBx8dKtVpNUf2hf45z"
        "oTsR/LG0KTPUnjthU4i9I2McmLhMqAKk4/qCiYrNoSy8ft95fGNot8z8O5x95PY2"
        "7YZsoLtpDlwJ5rFrPnqj8W3bZacseI7V5kt6Sxv2m+gThh6bk1TXafkBS1vmT4aL"
        "yghbb95vghNune0L/jh29vwIyIru8+Mn6dQvrvdmZAP0arY3tqbR2WiuCtlT8tte"
        "aJWwT+MxCGNSquGffyYzToWDzVeKRKDhAwt24Zgo6T+qNRr7sq0vnYbOBkhcn7T/"
        "qvNfeSdh7/DUK2XP5Vnk2NTGF51A1IcU+R7lx0IaWbqGMDt6Bq6GdcC7iyP5AxLm"
        "VOEMhguHg/UODHUkmj6VfR1AXHbePGyiSiWgsQD45aztPCm4EoYwUVC1d1kCsu98"
        "pF+TgvixKzVN/pP5w6Y5RN/3gO6vuOiDoW5XZ3OcTVnYPF1Y8O4TxOlNi/+lTNZI"
        "6g2hv37yRYmVU+OHmwPPBnNE4XejuXzY24p7J969woM1UUWiNBbzDd87gpH5vnit"
        "X7Nghq8sLC4k2tPeByHzJNAkVBfgNBciU4uL53eL62+/Uo5sa8mvhTeI8do2TxR+"
        "MS4O9paLablj4Tmms2QoektsaiuWQ8STRiqD8TK1cDkorujalU3x98sCe03hrMCu"
        "eh/EasEukcf9OrC6mEbe+EkLqITLPhcfAKKONNS9cUh9HFv/Zc7pxnYb/8sYBmfA"
        "aGdsda2uq+bAOuB3ZT9i8PW0SIpLU3W9Y3EE6yCkB9mYo8iC1WkMDxylnCK9xzwj"
        "5E9LclHbcUJeAAJ4MZdsYDKghld4K0PKmPFHggyeDjCMsF74w0CCJN0xM7c/IXjP"
        "zhapJR3E/iArpsacHA84gwrTrNep2CHhwtEHgtehxhfbhVki/eNNadJkTX4JqYcq"
        "aHriHJRlQ++QIN45EdmFshGkSSuW0yHLadJUgnUXDds6Kq9L86f2yVaWVwwfJ2k+"
        "wVPnyRV98uacMiVdrGQRE5AA4CUGrgvtnkcqekhoXlR4XuQflHEwR8VFCPBi+bgT"
        "Qsaqi4HvfBsh/40dSvXB/pUOOjLrEy0LTFUxZJ3K9+qPpXum+oOl8tVhu2D5EKwL"
        "A0rT/6MZpnuOWb6dDoAcoJxqwgrDK/Ay/Klz/dTFbbfeE6tqE6tz0f4u2H6edmWt"
        "CDbt7BtPAcAy5mwRfp3JgzQMJ8BBdbkcxBR031rj4BYYG31rFwdFwmw06MTemWH1"
        "Kvti4NECvwsLZ8gJU3jFzsmnR3DP962SYKXdylgFO1uAsxCBncJIJuGf/b9Itv7J"
        "50DInvy+7iuLUEWo5JtpdGNUF4LDUHDHuUObJW4fUP6Fe7cJoX/XaZSTYscetM8T"
        "Lnx7UVMs0lyt1VMbZZ+wlfpV/Tolm/ehd11liazA0/hibwFTtP0Tsh5/S4aQJaiQ"
        "jN2z7qbk41olbWEzGG8QabQMyr+TL+0Ugov5Iw8RSrglo/Qust0thFc47LNfKQmG"
        "wT3Osm5II8awONDGWrDu289fsK5HX200wiK1BKNzq1PaZL33+YyfVAVYxXsnT7oJ"
        "S+1YjjjNbyiTb/zhRbQVyOTEcgISLAKtE1/615y73CiRVLYRUdWvhZtr1fLZP4N7"
        "ZBvxe1LFlkXxRRzmyXbfxrfppmGOZJZxAw7D+tLUtu14Ie9hbRfpRe37PeUEpc0q"
        "PbMjIyAVDNMGEHsisqN85F3ZUtVOKtYtCLy2c4THWTjvmg3Sp1L1o+Y7SL/iWGtk"
        "HFdHFcbAIOViOeuhD5lFx/782/58Gz6YqH63yzZXb7pARUip5hEoNl1lzuvu9vwl"
        "d8LFd5W8zNfyIISmCiVelZucx8nV20JCSExzkJa46QAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAFDxMZHCYnLzBlAjBpyikrHqtffFqFH7Iq+SOYDzy49qGQZvJ3"
        "bU1+40bwljFAuwZp2XYk1PlnRmc52jgCMQDJyBtyiie3NB2TVdnGsD2Is5WvxzZI"
        "jppz3JY7jKiCJY3kXvdK28RJWGdqUYmhT44="
    ),
    "sWithContext": (
        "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"
        "D6wWt5q68jw2TI1/Bs1Y0aCzQu14D7vey2I="
    ),
}


# Vector 154's published fields, draft-ietf-hpke-pq-05 Appendix A.6.1: entry
# index 5 (mode 0, kem_id 81, kdf_id 2, aead_id 2) of hpkewg/hpke-pq
# test-vectors.json, whose SHA-256 is VECTOR_154_SOURCE_SHA256, with
# encryption 0's fields under their `encryptions[0]` names. Each value is the
# JSON field's hex as published.
VECTOR_154_SOURCE_SHA256 = (
    "35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c"
)
VECTOR_154_PUBLISHED = {
    "info": (
        "3466363436353230366636653230363132303437373236353633363936313665"
        "3230353537323665"
    ),
    "ikmE": (
        "a2aa5d3e682abee327d4d258e47fdf9b987efc96a15e1f11fd81413206d1ae2a"
        "b11e0d808cb65a680cf32b00eed796e02d149f3454974db3e1751cf2fc1916e0"
        "d887c307c18b28645809760d00d6191a"
    ),
    "ikmR": (
        "14c036a5e3c4af452baccdcd62cf818f250607076c299636e5c8074b3c757df1"
    ),
    "skRm": (
        "0ba4a1ff718a4444da0016d59f449e28d8abdeac107ee105e5ac0dc1e8219b37"
    ),
    "pkRm": (
        "dd5407b4430e39f3416a6bc8e7d43b2a72c4f7480b1fd19e0c552af07b8f5bba"
        "626c2c462724600d3b1598a254fa287661f14d1cf53a08019cb352b7078b2e6d"
        "a44afb80467bc58c0b016933941a386609b66c8fecb0802ed41559dbb80ea577"
        "3d3c446f60c103d121049722f7106658422b1a074ccac083e3503a70a259ad15"
        "358b49b08f7b6502125cae1c18f3e596e4318297b3634e5a57a1275b60499b6f"
        "e88372520f3ce62e90d36300c7395769227075a796943e9c257e213791a9fba9"
        "55647167951bab3b8fd1a6baa6fca016ec51d59caed7bc45b77c1417ea1ae266"
        "2e96d2338cf5a81178071ea127891788511731dd450b60c125f3cb10a847b9e9"
        "558455608271a3b26ab3a996a697421441e28a4cc410c04b35379c04098f2415"
        "097481fb1c8a5e25392c56130e948c17d59bc0f01ac9353359ec6d5d19cbbe75"
        "589033717f797fb967c01877272d4509fb3c8259a13dc7d78eebb51c152bab16"
        "2b5259f0a36e3c2f8468ac14c279b65929070546f3b572d2b84324943c227011"
        "c878533629c96a235b4d88b498c0bba890535f00c98c01b620e3c5b293014d23"
        "00f07b9d6c6a8e4c09c05532b5b4017099d1262f299f7b92663fbb074d115a29"
        "f7a7d56b366a6cc48c931b19d12cb6ea28487a0c27d0cd5df93349b8c5f8d595"
        "6196543e429d41f82d734c8dc5281d214c7b7ab32d9dba2c79b0007f229ad1b0"
        "2e91c3ad1abc8d3ac16a9b951610d5293204522f4b049c77905115418ce571c1"
        "ac43906799a2898f901105efe93c5acca2fbc72fc61a96a13b6869931009da8b"
        "2f472914828908d85fd4806fb12a28b254b8f600c9b9a41ada526e41c8719ffa"
        "71a7638c1ed4b4d86972e6da7442d98a5a9b8c5dd69fa5dc5c76a11f2a439436"
        "c779b255604f2947205434cd8a155852864d009fc062623f5c89f3c381be153e"
        "0479b032240e1c762e67d81728993f14431c8b0b3d3bb9103cb0262ef34d02d9"
        "a3cef9bd25845a392320156784adb54df0691428d7b290827903abaa8fc009c5"
        "7881a42c09dfa7bd9ec8c3e234b9f107ac00b42964266fd615b25bd906a1c762"
        "a9f7678b56af6b9598e9db1fd1573f6dd803885b3907a0c4d618a6337b29f37c"
        "8515509755e74e7364a6b32447cba852aa396ad9863a8d444aa39b519855bd8e"
        "f40488776c02997033a4a6ac9520d898972b7aa49edc50d4b9143197974b1b3e"
        "36668bccc0be1754a263ba63ada761aa852717050eec3b36a46835828569c527"
        "bae503725679654e652520c5369fb0b862174110d5b36cd5c91d78c6d49752ef"
        "c5c10b8a6dd51ba20dbc384cc20a30308912644090c8726536a35c906a752476"
        "63798b94a3647de50caea55324825719f99d2b649e7d77be5e242a3227c89f41"
        "98da3c59e81c5f1b999e5601968ef5b1ca6574b2501c33383fbe92ad8ff5a2ba"
        "98b60428153b463ff32131c49b6272681dbe2299e8d292a163b903d7911dfc61"
        "afa104e01433c2ab322b884743d338be8272e11561e51a4d53d371daf430d41c"
        "997192ac2c27197385cd5a373bfc3ca8d6db042e16076afa6ac31abceea7bff7"
        "3915c42acb25077405438ba8989ccd44b05d4043f8a3217b05bf899c8651bcc7"
        "40ba9a678c6b9bc9313bc21a8a38205e079d1051a6bf1071f6a0a38f3a0db88a"
        "7c9415cd5af72c3dd247bd20b14ea0a1d988816f101e302c9bf3918839e68a4f"
        "19c621e446940305c0567dbb2c8f6fb0257d09727e164a021b562a1bc2cde1b0"
        "64dac144ba4f84f14ebee5999db03b2d892d629c134fca1457b851b1891f0554"
        "37caeba081814b029672b21c9a4283384bc93a8579ca5eb99067d84c0e10c3b5"
        "bc1d7311829f95458a0b40e52681b1c262112b6c7f374ea86978359c096dfcaf"
        "af097d520b10c021c2d0e0ab9dd8570d9b3f884448379367caabbbe924478f72"
        "b0470c7c1ed956fe4b791db29ac9b6b905a8aac1b904fff757fddb27348932a6"
        "560f4b776c2a74510b11379800b538b27114715273f43f9f7acb63b3addf3019"
        "66591b963979028449cef3802269c8f94282364546ce91957b509c5f5696cfa4"
        "9bb1eacae0219c963b802b35986a0b857c0144a9d1cab7d29d851970bda11b2c"
        "86811023b216d4930ca94f97d80b7b65a0cb7a9ada2b37bde4355c5b65c5ec15"
        "b1eb61530b04566a4299e91afbef01cc121f19ab90b705b5bf2e57373c16c686"
        "04a70238ee7c3f7e7d364957e5f4e32fa6747c811fb22b7efde99966fd0da372"
        "510c6e1fce1b25ce287707e5b3b0a2384e884cc6a3ac281fa6f5705d09ef0a82"
        "3bfed3af81d8e5a38bb914d2269de2a4e47a1d7cdc6d85cbc009ea787f2eefed"
        "4b"
    ),
    "enc": (
        "6252bc46bca0a8fea250a751deef5ebcd053d86881cab58afe159028253fa5be"
        "d2fb7eca382831b2e9a0714629521466d6092509a0892e93d927d177c9b0ccfe"
        "66e2fa44f2f1426ce7148cab999bcdae2e3db25ced0d669c078772346cdf7b12"
        "fca942f5ea27ab175e74b861d1aac098384e848537627d21b64f460e008b8c5a"
        "15c6811c892d49a053f8a1c06a8b1960b4650a8c7f91ecaf50079e34e2aeb1bb"
        "45935cd4b578cb7a2578b2cd4215f803a02353d9bc83f096e2982b41e9e089d1"
        "58b4dade7959915d2ae7b66c9ec4aa9f5f85faa62a8d4cedaace187eef5da43f"
        "f523b4de139cfb7ee3edda8d2e45af7b591646920836ac97d83067a5f3ccc9bd"
        "f6b10958b2542a600dd5e27d51d3a3179aa82260b272f3580bd76c19d6c7f996"
        "0a04d72197904800a35234b84c50c142e68ddccc5a89dcb94491a1f03981bc1c"
        "4d033f48fb18b4da14bdfb64b4e2e9985f21d634e3a4a88ca9f2782a2f11c796"
        "32e23139b2c26d16de006c211f09493a7985e5eac0952a65449ecb84c2d0b7c7"
        "ee27c5c127851b9b8061f8f9c64d6e98650bbe7321a2fad69fa6ced8adffdad8"
        "f40dbd7122406211c09957d37eeab1721200abf815e66b0afa5d2986f66afa9b"
        "80bfcd0bbdd6b848a19486f5a2daff4793b54d0a1ab99593977dbf5619599199"
        "78f21d6b924fc19cdd54572b72f1f6fb4f765501b955dc833bf627684f367e0b"
        "b02232ef428bd3aaa20aaebf36861432f6b1eaa022f5db22566d0065cc78f205"
        "9f777ded29c2f7218c8995a988fc81af98b9d97551efef39b72b84cab58154c9"
        "03ff724959d286d8159d1a0aee218ede82edb148286f7ff8fc8ec4a8fb48fe91"
        "2851a3a677f6c27529edb36d811402a9e5658aade9e91df8c13765e41aca064b"
        "14397613426dfb51f7971c29d8d688233a4e3a1e6e1c96e1c1ec39b4d2c0fbc5"
        "258e1f363ce11c803183e4af52777ec4750dde7d499f4d8e1a69f78af8e3c2e7"
        "5bb8de85376ab29d7f3da499a8480196258436386151b57252d104a061112721"
        "b73ce1f2f5bb0334fd417d88bab0fdac368f46b2db22330adb6cd8e747dc14ef"
        "f8cef6353c94f9525f6d0c1d32ec20b7ec624ad8df4b5e82b72375bee995fad8"
        "c9694e765e2c5ff3d97e9cddf8848618bf08c7680f1a9f2cef663f81ad95f8ac"
        "a6855f8aec99157ce9758883877326d08d75872a549f524cc5abadc3b007f9ad"
        "37072376e97f7c7997b1548dcef72ebb751251a1f499c6d79bd4a6ce83331d44"
        "9aff880e19473fea5ec9387ff984f24d56a7dd58426af98203506a7d7e8c0039"
        "9144e91d9283e4cda4c3d7b7baa58bd7b58028101e57ef0410eb6bdf15aaad25"
        "949f0e4e3610655197a6b6a6d9941109828299c567cb68bd18e2359552959bea"
        "6ac6d51c181caf35b0f5fa0a6b075c3309bb06ff3bf36c6110241be25bb26b5c"
        "36b74059fb0c72a0af36e65e8ea7cd4836f79931fa72b0606941a7f1474cab15"
        "0b90ef2f7bd69b994e128177f387e6963dd7d5c15899230163b743cda48777fe"
        "95d64d5a61278e2375e77a556e0ee52ef944e36a141123d6d03ba39db4481db4"
        "0a545aa14b91bb14663d717f93d2db3fbf838c4dfda0ad866b652a1f2dba6bec"
        "b1f856e1583305447824396bd2c8eb7ad02c86c9779aec904e85732141bef525"
        "fe5c271ccb655e7dbc5f82327971905e9e8c52bbddac260500a8e7667e206994"
        "7da3d62405fa357a0a96a937fd6b6ab9b0fc52fec997e63819fb1666db67429f"
        "c2971f8aa53ff690877fe1b4c334a82c416822cfd06e2eb783e7bc20a76c6596"
        "990b12f06e3a597764e2ca85b14f511e63eee821338d80451d714dc8fb2f3cc9"
        "a5077553f121ae5edc0ac2e37f70e6454bc5bc3582b4da9872fddde5a0abc3f9"
        "81fb5af044a78ec102827bccdca891218faeb27b0ccde8fb71f0b32dda854f73"
        "7dfb7811c386c7d833d3bc81952b83b964dd61464477fb50f86ff5eb5b6f3929"
        "928ab7cdec9974cfb97086fdf21ae4fd0d137ccb825d45584b5cadaac383abd8"
        "d8d7b97229aea44e0985db277fc8c38bc93b520dfb197e5a9106c48e903c2120"
        "e12a710261db45a17d41342a4053ce23b80fdfd90278dc64e0f6dc794d3740b3"
        "4a28041f00a5b70e3c1dcc6e60944fd1cf6dbad0907c55b5501cea7acbce32c0"
        "2066dab5a7f3bc2c2c237689b0299e18269df7252eab5e543ab03a777faef62f"
        "04d1b38e73e0254b09c72a40c7a1e073dc3725a32f5d9de0e9de45d907b4cba4"
        "8c3e078b4dcd78668b3ebd5c67b1682aa5beaed5e02473d713ff3181acd63c98"
        "fde2f301e53c92b751c7dae053d7914f5c0c4633c0b16377c47fe22c64ec4bae"
        "84"
    ),
    "shared_secret": (
        "226311ca7023793ede9bd9503137298e036add770ea5a6c46efbd17e2c1a0855"
    ),
    "suite_id": (
        "48504b45005100020002"
    ),
    "key": (
        "26143789a8c64c529d174ee0a614460bdefdcb82dfae5eb82821deb7bab61dc8"
    ),
    "base_nonce": (
        "b0dc993388b766c96e7a8267"
    ),
    "encryptions[0].aad": (
        "436f756e742d30"
    ),
    "encryptions[0].nonce": (
        "b0dc993388b766c96e7a8267"
    ),
    "encryptions[0].pt": (
        "3432363536313735373437393230363937333230373437323735373436383263"
        "3230373437323735373436383230363236353631373537343739"
    ),
    "encryptions[0].ct": (
        "1af5c6176d191f913bb9a39ae6af2c5847d5effca2d794242de5464ef287bfd6"
        "d5f6735bab1b42b3d29a6b131a91b180b04dbf6afc395bdc35f2b8558db9c62c"
        "e54c81872b42d222459a"
    ),
}



# The order n of the P-384 group (SEC 2 §2.5.1, FIPS 186-5 D.1.2.4).
P384_N = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973",
    16,
)
# Length of an ML-DSA-87 signature, the part before the composite's DER.
MLDSA87_SIGNATURE_LEN = 4627


def published_field(fields: dict[str, str], name: str, sha256: str, b64: bool) -> bytes:
    """Decodes one published field and checks it against its pinned SHA-256,
    the value spec 25 prints where it prints one."""
    raw = base64.b64decode(fields[name], validate=True) if b64 else bytes.fromhex(fields[name])
    assert hashlib.sha256(raw).hexdigest() == sha256, f"published {name} differs"
    return raw


def der_integer(value: int) -> bytes:
    """A minimal DER INTEGER for a positive value."""
    body = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return bytes([0x02, len(body)]) + body


def ecdsa_der_parts(der: bytes) -> tuple[int, int]:
    """(r, s) of a strict DER ECDSA-Sig-Value with short-form lengths."""
    assert der[0] == 0x30 and der[1] == len(der) - 2, "not one DER SEQUENCE"
    at, values = 2, []
    for _ in range(2):
        assert der[at] == 0x02, "not a DER INTEGER"
        length = der[at + 1]
        values.append(int.from_bytes(der[at + 2 : at + 2 + length], "big"))
        at += 2 + length
    assert at == len(der), "trailing bytes after s"
    return values[0], values[1]


def low_s_composite(label: str, signature: bytes) -> None:
    """Emits a published composite signature's DER, the DER of (r, n − s), and
    the SHA-256 of both signatures (§9.5 refuses an `s` above n/2)."""
    assert len(signature) == MLDSA87_SIGNATURE_LEN + 103
    der = signature[MLDSA87_SIGNATURE_LEN:]
    r, s = ecdsa_der_parts(der)
    assert der == bytes([0x30, len(der) - 2]) + der_integer(r) + der_integer(s), "DER not strict"
    assert s > P384_N // 2, "the published s is already low"
    low = P384_N - s
    assert 0 < low <= P384_N // 2
    body = der_integer(r) + der_integer(low)
    low_der = bytes([0x30, len(body)]) + body
    low_signature = signature[:MLDSA87_SIGNATURE_LEN] + low_der
    emit_hex(f"{label}.sha256", hashlib.sha256(signature).digest())
    emit_hex(f"{label}.der", der)
    emit_hex(f"{label}.low_s_der", low_der)
    emit(f"{label}.low_s_len", str(len(low_signature)))
    emit_hex(f"{label}.low_s_sha256", hashlib.sha256(low_signature).digest())


def hkdf_sha384_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(48), ikm, hashlib.sha384).digest()


def hkdf_sha384_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha384).digest()
        out += block
        counter += 1
    return out[:length]


def emit_post_quantum() -> None:
    """Vectors 153, 154 and 155 (§25.43).

    Vector 153 is RFC 10073's composite vector and Vector 154 the
    draft-ietf-hpke-pq-05 A.6.1 vector. This holds their published fields,
    pinned by the SHA-256 values spec 25 prints, and emits them. It computes
    Vector 153's `M'` from its `m` and `ctx` under `09-security-model.md` §9.5,
    and its low-`s` forms: the DER of `(r, n − s)` of each published ECDSA
    part and the SHA-256 of each signature carrying it. It computes Vector
    154's `skRm` from `ikmR` (`DeriveKeyPair`, SHAKE256) and its `key` and
    `base_nonce` from `shared_secret` and `info` (RFC 9180 `KeySchedule` over
    HKDF-SHA384), and checks each against the published value. The
    ML-KEM-1024 arithmetic behind `pkRm`, `enc` and `shared_secret` and the
    AES-256-GCM behind `ct` need libraries the standard library lacks, so
    those it echoes. Vector 155 is the `wrapping_key_id` of Vector 154's
    `pkRm`: `SHA-256("SCP-WRAPPING-KEY-ID-V1:" ‖ BE16(kem_id) ‖ public_key)`
    (§9.5)."""
    section("§25.43 Vector 153 RFC 10073 composite signature")
    emit_hex("vector_153.source_sha256", bytes.fromhex(VECTOR_153_SOURCE_SHA256))
    fields = VECTOR_153_PUBLISHED
    message = base64.b64decode(fields["m"], validate=True)
    context = base64.b64decode(fields["ctx"], validate=True)
    assert message == b"The quick brown fox jumps over the lazy dog."
    assert context == b"The lethargic, colorless dog sat beneath the energetic, stationary fox."
    pk = published_field(
        fields, "pk", "f5736b5f8dd94841eea0edac1781ea5dbd4086e85544a8d63e73504c2b7507ac", True
    )
    assert len(pk) == 2689
    emit_hex("vector_153.pk", pk)
    emit_hex("vector_153.pk_sha256", hashlib.sha256(pk).digest())
    sk = published_field(
        fields, "sk", "c0bd4043b10d622b7cf4ff9ae50be6ebea06b357d78953285be5c7536c253749", True
    )
    assert len(sk) == 96
    assert sk[32:39] == bytes.fromhex("303e0201010430"), "sk lacks the RFC 5915 head"
    assert sk[87:] == bytes.fromhex("a00706052b81040022"), "sk lacks the RFC 5915 tail"
    emit_hex("vector_153.sk", sk)
    m_prime = (
        b"CompositeAlgorithmSignatures2025"
        + b"COMPSIG-MLDSA87-ECDSA-P384-SHA512"
        + bytes([len(context)])
        + context
        + hashlib.sha512(message).digest()
    )
    assert len(m_prime) == 201
    emit_hex("vector_153.m_prime", m_prime)
    with_context = published_field(
        fields,
        "sWithContext",
        "83adca8e38c0ebbf52241b641b0af621327365300332d179bec33a249e92eec2",
        True,
    )
    emit_hex("vector_153.s_with_context", with_context)
    low_s_composite("vector_153.s_with_context", with_context)
    empty_context = published_field(
        fields, "s", "d9f52c723e87f55fefaaade27637a55bfa5ab32a42ee0173c6e48219109878db", True
    )
    low_s_composite("vector_153.s", empty_context)

    section("§25.43 Vector 154 MLKEM1024-P384 HPKE, draft-ietf-hpke-pq-05 A.6.1")
    emit_hex("vector_154.source_sha256", bytes.fromhex(VECTOR_154_SOURCE_SHA256))
    hpke = {name: bytes.fromhex(value) for name, value in VECTOR_154_PUBLISHED.items()}
    suite_id = b"HPKE" + (0x0051).to_bytes(2, "big") + (2).to_bytes(2, "big") * 2
    assert hpke["suite_id"] == suite_id
    info = hpke["info"]
    assert len(info) == 40
    emit_hex("vector_154.info", info)
    emit("vector_154.info_text", info.decode("ascii"))
    emit_hex("vector_154.ikm_e", hpke["ikmE"])
    emit_hex("vector_154.ikm_r", hpke["ikmR"])
    sk_rm = hashlib.shake_256(
        hpke["ikmR"] + b"HPKE-v1KEM" + (0x0051).to_bytes(2, "big") + (13).to_bytes(2, "big")
        + b"DeriveKeyPair" + (32).to_bytes(2, "big")
    ).digest(32)
    assert sk_rm == hpke["skRm"], "DeriveKeyPair(ikmR) differs from the published skRm"
    emit_hex("vector_154.sk_rm", sk_rm)
    pk_rm = published_field(
        VECTOR_154_PUBLISHED,
        "pkRm",
        "2fa438cda8bdfa993e8286a31a3c7d90766dacd114131cd5dfecf466eab936e3",
        False,
    )
    assert len(pk_rm) == 1665
    emit_hex("vector_154.pk_rm", pk_rm)
    emit_hex("vector_154.pk_rm_sha256", hashlib.sha256(pk_rm).digest())
    enc = published_field(
        VECTOR_154_PUBLISHED,
        "enc",
        "dca2c5ed53db453080df9de9e7d38191d10f8362fc9b47c57650c357ed99588c",
        False,
    )
    assert len(enc) == 1665
    emit_hex("vector_154.enc", enc)
    emit_hex("vector_154.enc_sha256", hashlib.sha256(enc).digest())
    shared = hpke["shared_secret"]
    emit_hex("vector_154.shared_secret", shared)

    def labeled_extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
        return hkdf_sha384_extract(salt, b"HPKE-v1" + suite_id + label + ikm)

    def labeled_expand(prk: bytes, label: bytes, ctx: bytes, length: int) -> bytes:
        labeled = length.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + ctx
        return hkdf_sha384_expand(prk, labeled, length)

    ks_context = (
        b"\x00"
        + labeled_extract(b"", b"psk_id_hash", b"")
        + labeled_extract(b"", b"info_hash", info)
    )
    secret = labeled_extract(shared, b"secret", b"")
    key = labeled_expand(secret, b"key", ks_context, 32)
    base_nonce = labeled_expand(secret, b"base_nonce", ks_context, 12)
    assert key == hpke["key"], "KeySchedule key differs from the published key"
    assert base_nonce == hpke["base_nonce"], "KeySchedule base_nonce differs"
    assert hpke["encryptions[0].nonce"] == base_nonce, "encryption 0 is not at sequence 0"
    emit_hex("vector_154.key", key)
    emit_hex("vector_154.base_nonce", base_nonce)
    emit_hex("vector_154.encryption_0.aad", hpke["encryptions[0].aad"])
    pt, ct = hpke["encryptions[0].pt"], hpke["encryptions[0].ct"]
    assert (len(pt), len(ct)) == (58, 74)
    emit_hex("vector_154.encryption_0.pt", pt)
    emit_hex("vector_154.encryption_0.ct", ct)

    section("§25.43 Vector 155 wrapping_key_id")
    preimage = b"SCP-WRAPPING-KEY-ID-V1:" + (0x0051).to_bytes(2, "big") + pk_rm
    assert len(preimage) == 1690
    emit_hex("vector_155.preimage_head", preimage[:25])
    emit("vector_155.preimage_len", str(len(preimage)))
    emit_hex("vector_155.wrapping_key_id", hashlib.sha256(preimage).digest())


def main() -> int:
    self_test()
    _LINES.append("SCP §25 test vectors — ECDSA on NIST P-256, RFC 6979, SHA-256")
    _LINES.append(
        "cryptography cross-check: "
        + ("enabled" if _HAVE_CRYPTOGRAPHY else "unavailable")
    )
    emit_reference_keys()
    emit_canonical_encoding()
    emit_signing_vectors()
    emit_padding()
    emit_merkle()
    emit_typed_leaves()
    emit_provenance_hash()
    emit_fingerprint()
    emit_proposal()
    emit_hpke_info()
    emit_identity_link_attestation()
    emit_hash_only_vectors()
    emit_pseudonym_derivation()
    emit_cross_target_pseudonym()
    emit_pseudonym_announcement()
    emit_trust_attestation()
    emit_keypackage_attestation()
    emit_key_event_signatures()
    emit_custody_registry_key_state()
    emit_commitment_and_service_record()
    emit_reveal_ranking_and_text_form()
    emit_webpush()
    emit_challenge_vectors()
    emit_participation_seed()
    emit_push_signing_bytes()
    key_positions = emit_key_positions()
    emit_custody_probe()
    emit_device_attestation()
    emit_context_leaf_commits()
    emit_child_params()
    close = emit_founding_region_and_close()
    emit_child_extension(close)
    emit_node_list()
    emit_context_leaf_leaf()
    emit_join_key_and_carrier()
    emit_head_route_records(close)
    emit_context_records(close)
    emit_join_bundle_parts(close)
    emit_contested_branches(key_positions)
    emit_submissions()
    emit_answers_and_address_records()
    emit_reattestation_and_drop_proof()
    emit_misconduct_attestation()
    emit_headless_backups()
    emit_broadcast_and_key_destruction()
    emit_broadcast_epoch_advance()
    emit_post_quantum()
    print("\n".join(_LINES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
