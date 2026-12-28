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
import functools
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

# The RFC 10073 context strings of `09-security-model.md` §9.5, one per role
# of the signing key.
CONTEXT_LEAF = b"SCP-LEAF-SIGNATURE-V1"
CONTEXT_ROOT = b"SCP-ROOT-SIGNATURE-V1"
CONTEXT_ACTIVE = b"SCP-ACTIVE-SIGNATURE-V1"
CONTEXT_HOST = b"SCP-HOST-SIGNATURE-V1"
CONTEXT_PARTICIPATION = b"SCP-PARTICIPATION-SIGNATURE-V1"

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


@functools.lru_cache(maxsize=None)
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


# Most multiplications start from G and so repeat its doublings.
@functools.lru_cache(maxsize=None)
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
    for index in (1, 2, 3):
        key = composite_reference_key(index)
        emit(f"composite_{index}.public_key_len", len(key.public))
        emit_hex(f"composite_{index}.public_key_sha256", sha256(key.public))
        emit_hex(f"composite_{index}.p384_point", key.public[2592:])
        emit_hex(f"composite_{index}.key_id", key.key_id)


def composite_sign_and_emit(
    label: str, preimage: bytes, key_index: int = 1, context: bytes = CONTEXT_ACTIVE
) -> bytes:
    """Emits a preimage, its canonical hash, and the composite signature §25.2's
    key `key_index` makes over the whole preimage under `context` (§9.5).
    Returns the canonical hash."""
    digest = sha256(preimage)
    emit(f"{label}.preimage_len", len(preimage))
    emit_hex(f"{label}.preimage", preimage)
    emit_hex(f"{label}.canonical_hash", digest)
    emit_composite_signature(label, composite_reference_key(key_index), preimage, context)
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
    composite_sign_and_emit("vector_5", inner_envelope_preimage(None))
    composite_sign_and_emit("vector_6", inner_envelope_preimage(PROVENANCE_HASH))

    section("§25.5 Vote")
    emit_hex("vector_7.proposal_id", VOTE_PROPOSAL_ID)
    emit_hex("vector_8.nonce", RESET_NONCE)
    composite_sign_and_emit(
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
    composite_sign_and_emit(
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
    emit_inclusion_paths()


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
# §25.8 Vector 162 — index-bound inclusion paths (RFC 9162 §2.1.3)
#
# The audit path of leaf m in the tree of n leaves is RFC 9162 §2.1.3.1's
# PATH(m, D[n]). The reference verifier below is §2.1.3.2's: it derives each
# step's side from the leaf index and the tree size and never from the path.
# The generator asserts that it accepts every path, and that it rejects the
# path of each index relabelled as any other index of the same tree.
# ---------------------------------------------------------------------------


def audit_path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n == 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if m < k:
        return audit_path(m, leaves[:k]) + [merkle_root(leaves[k:])]
    return audit_path(m - k, leaves[k:]) + [merkle_root(leaves[:k])]


def verify_inclusion_rfc9162(
    index: int, size: int, leaf: bytes, path: list[bytes], root: bytes
) -> bool:
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = interior_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = interior_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def emit_inclusion_paths() -> None:
    leaves = [leaf_hash(bytes([c])) for c in b"ABCDEFGH"]
    for n in range(1, 9):
        root = merkle_root(leaves[:n])
        emit_hex(f"vector_162.n{n}.root", root)
        for i in range(n):
            path = audit_path(i, leaves[:n])
            assert verify_inclusion_rfc9162(i, n, leaves[i], path, root), (n, i)
            for j in range(n):
                if j != i:
                    assert not verify_inclusion_rfc9162(j, n, leaves[i], path, root), (n, i, j)
            for k, node in enumerate(path):
                emit_hex(f"vector_162.n{n}.i{i}.path[{k}]", node)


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
        # The event log hands its signer the 32-byte canonical hash
        # (`scp-event-log` `compute_event_canonical_hash`), and the reference
        # composite key signs those bytes under `SCP-ACTIVE-SIGNATURE-V1`.
        signature = emit_composite_signature(
            f"vector_32.event_{sequence}",
            composite_reference_key(1),
            digest,
            CONTEXT_ACTIVE,
        )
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

# Each fixture key is the composite key of the seed `[tag; 32]` (§9.5 "Keys
# from seeds"), and §9.11 writes it as its 32-byte `key_id`.
def _fingerprint_key_id(tag: int) -> bytes:
    return composite_signing_key(bytes([tag]) * 32).key_id


def fingerprint(
    id_x: bytes,
    root_x: list[bytes],
    active_x: bytes,
    id_y: bytes,
    root_y: list[bytes],
    active_y: bytes,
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
        parts.extend(fixed_field(member) for member in root_set)
        parts.append(fixed_field(active))
    preimage = b"".join(parts)
    return preimage, sha256(preimage)


def emit_fingerprint() -> None:
    section("§25.9 Key-continuity fingerprint")
    ROOT_A_1, ROOT_A_2, ACTIVE_A = (_fingerprint_key_id(t) for t in (0x41, 0x42, 0x43))
    ROOT_B_1, ACTIVE_B = (_fingerprint_key_id(t) for t in (0x44, 0x45))
    emit_hex("fingerprint.identifier_a", IDENTIFIER_A)
    emit_hex("fingerprint.identifier_b", IDENTIFIER_B)
    emit_hex("fingerprint.root_a_member_1", ROOT_A_1)
    emit_hex("fingerprint.root_a_member_2", ROOT_A_2)
    emit_hex("fingerprint.active_a", ACTIVE_A)
    emit_hex("fingerprint.root_b_member_1", ROOT_B_1)
    emit_hex("fingerprint.active_b", ACTIVE_B)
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
    composite_sign_and_emit(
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
    composite_sign_and_emit(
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

# The composite keys of Vector 37: the leaf `signature_key` and the `#active`
# key that signs, each from a 32-byte seed under Vector 158's derivation.
VECTOR_37_LEAF_SEED = bytes.fromhex("44" * 32)
VECTOR_37_ACTIVE_SEED = bytes.fromhex("55" * 32)
# The `active_key_algorithm` byte of the composite, §9.18.17.
KEY_ALGORITHM_COMPOSITE_ATTESTATION = 0x01
HPKE_PUBLIC_KEY_LEN = 1665


def composite_public_from_seed(seed: bytes) -> bytes:
    """The 2,689-byte composite public key Vector 158's derivation gives."""
    mldsa_seed = hkdf_sha384(seed, b"SCP-COMPOSITE-MLDSA87-SEED-V1", 32)
    p384_input = hkdf_sha384(seed, b"SCP-COMPOSITE-P384-SCALAR-V1", 56)
    d = (int.from_bytes(p384_input, "big") % (P384_N - 1)) + 1
    key = mldsa87_public_key(mldsa_seed) + p384_public(d)
    assert len(key) == 2689
    return key


def fixture_expand(name: str, length: int) -> bytes:
    """`length` bytes of SHA-256(`SCP test vector <name>` ‖ BE32(i)), i = 0, 1, …"""
    label = b"SCP test vector " + name.encode()
    out = b"".join(sha256(label, i.to_bytes(4, "big")) for i in range((length + 31) // 32))
    return out[:length]


def emit_keypackage_attestation() -> None:
    section("§25.23 KeyPackage attestation")
    leaf_signature_key = composite_public_from_seed(VECTOR_37_LEAF_SEED)
    active_key = composite_public_from_seed(VECTOR_37_ACTIVE_SEED)
    leaf_encryption_key = fixture_expand("leaf encryption key", HPKE_PUBLIC_KEY_LEN)
    init_key = fixture_expand("init key", HPKE_PUBLIC_KEY_LEN)
    wrapping_key = fixture_expand("wrapping key", HPKE_PUBLIC_KEY_LEN)
    assert len({leaf_encryption_key, init_key, wrapping_key}) == 3
    init_key_hash = sha256(init_key)
    issued_at, expires_at = 1_700_000_000, 1_700_086_400

    # §9.5.2's ten fields of a `key_package` leaf: field 4 is SHA-256(init_key).
    preimage = (
        b"SCP-KEYPACKAGE-ATTESTATION-V1:"
        + var_field(ID_LEAF_ATTESTER)
        + leaf_signature_key
        + leaf_encryption_key
        + init_key_hash
        + wrapping_key
        + var_field("#active")
        + active_key
        + u8(KEY_ALGORITHM_COMPOSITE_ATTESTATION)
        + u64(issued_at)
        + u64(expires_at)
    )
    assert len(preimage) == 30 + 60 + 2689 + 1665 + 32 + 1665 + 11 + 2689 + 1 + 16
    # The `0xFF03` body: what the leaf does not carry, then the signature field.
    body_head = (
        var_field("#active")
        + active_key
        + u8(KEY_ALGORITHM_COMPOSITE_ATTESTATION)
        + u64(issued_at)
        + u64(expires_at)
        + b"\x01"
        + init_key_hash
    )
    assert len(body_head) + 4732 == 7482
    emit_hex("vector_37.leaf_signature_key_sha256", sha256(leaf_signature_key))
    emit_hex("vector_37.active_key_sha256", sha256(active_key))
    emit_hex("vector_37.leaf_encryption_key_sha256", sha256(leaf_encryption_key))
    emit_hex("vector_37.wrapping_key_sha256", sha256(wrapping_key))
    emit_hex("vector_37.init_key_hash", init_key_hash)
    emit("vector_37.preimage_len", len(preimage))
    emit_hex("vector_37.preimage_sha256", sha256(preimage))
    emit("vector_37.body_head_len", len(body_head))
    emit_hex("vector_37.body_head_sha256", sha256(body_head))
    emit_hex("vector_37.body_head_tail", body_head[-60:])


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
# §25.26 Post-quantum key events (`09-security-model.md` §9.7.4.2, §9.5,
# §9.18.17)
# ---------------------------------------------------------------------------
#
# Every event below is built here in §9.7.4.2's thirteen-field order. Every
# fixture key derives from the 32-byte seed SHA-256(label) under §9.5 "Keys
# from seeds", the derivations Vectors 158 and 159 pin, so a test rebuilds
# each key from its label alone. Composite and SLH-DSA signatures are hedged,
# so no vector prints one: scp-kel's tests/kel/vectors.rs signs each event
# afresh and has the chain validated.

KIND_INCEPTION = 0x01
KIND_KEY_STATE = 0x02
KIND_COMMITMENT_ROLLOVER = 0x03
KIND_ROOT_RECOVERY = 0x04
STANDING_ROOT_ABSENT = 0x00
STANDING_ROOT_COSIGNS = 0x01
STANDING_ROOT_LOST = 0x02
ROLE_ROOT = 0x01
ROLE_ACTIVE = 0x02
ROLE_HOST = 0x03
ROLE_DEVICE = 0x04
CONDITION_CURRENT = 0x01
CONDITION_SUPERSEDED = 0x02
CONDITION_COMPROMISED = 0x04
CUSTODY_PASSKEY = 0x01
CUSTODY_SOFTWARE = 0x09
# `KeyAlgorithm`, the snapshot's and the continuation's byte (§9.7.4.2 "Key
# algorithm").
KEY_ALGORITHM_BYTE_COMPOSITE = 0x01
KEY_ALGORITHM_BYTE_SLH_DSA = 0x02
KEY_ALGORITHM_BYTE_MLKEM = 0x03
# `SigningAlgorithm`, field 7's byte and the `BE8` of a `key_id` (§9.5). Its
# values coincide with the first two `KeyAlgorithm` values; the two registries
# stay apart here so neither reads the other's table.
SIGNING_COMPOSITE = 0x01
SIGNING_SLH_DSA = 0x02
CONTINUATION_ABANDONS = 0x00
CONTINUATION_COMMITMENT = 0x01
COMPOSITE_PUBLIC_KEY_LEN = 2689
RECOVERY_PUBLIC_KEY_LEN = 48
# §9.18.17 `MAX_EVENT_BYTES` and the signature size it counts per index.
SIGNATURE_LEN = {SIGNING_COMPOSITE: 4732, SIGNING_SLH_DSA: 16224}
MAX_EVENT_BYTES = 245_760
PREROTATION_SEPARATOR = b"SCP-PREROTATION-COMMITMENT-V1:"
KEL_EVENT_SEPARATOR = b"SCP-KEL-EVENT-V1:"
KEL_SEAL_SEPARATOR = b"SCP-KEL-SEAL-V1:"
KEL_ID_SEPARATOR = b"SCP-KEL-ID-V1:"
HOST_KEY_FINGERPRINT_SEPARATOR = b"SCP-HOST-KEY-FINGERPRINT-V1:"
ZERO32 = bytes(32)
# The absent form of a count-prefixed list, of the snapshot, and of the two
# composites, fields 9 and 12 (§9.7.4.2 "The absent-field sentinel").
SENTINEL = u32(0)


def composite_public_from_seed(seed: bytes) -> bytes:
    """The composite public key of a 32-byte seed (§9.5 "Keys from seeds",
    Vector 158): ML-DSA-87 `KeyGen_internal` over the first HKDF output, then
    the P-384 point of the reduced second output."""
    assert len(seed) == 32 and seed != ZERO32
    mldsa_seed = hkdf_sha384(seed, b"SCP-COMPOSITE-MLDSA87-SEED-V1", 32)
    p384_input = hkdf_sha384(seed, b"SCP-COMPOSITE-P384-SCALAR-V1", 56)
    d = (int.from_bytes(p384_input, "big") % (P384_N - 1)) + 1
    public = mldsa87_public_key(mldsa_seed) + p384_public(d)
    assert len(public) == COMPOSITE_PUBLIC_KEY_LEN
    return public


def recovery_public_from_seed(seed: bytes) -> bytes:
    """The SLH-DSA-SHA2-192s public key of a 32-byte seed (§9.5 "Keys from
    seeds", Vector 159)."""
    assert len(seed) == 32 and seed != ZERO32
    okm = hkdf_sha384(seed, b"SCP-RECOVERY-SLHDSA192S-SEED-V1", 72)
    public = slh_keygen_internal(okm[:24], okm[24:48], okm[48:])
    assert len(public) == RECOVERY_PUBLIC_KEY_LEN
    return public


class FixtureKey:
    """One fixture signing key: its label, `SigningAlgorithm` byte and public
    key. The seed is SHA-256(label)."""

    def __init__(self, label: str, algorithm: int) -> None:
        seed = sha256(label.encode())
        self.label = label
        self.algorithm = algorithm
        if algorithm == SIGNING_COMPOSITE:
            self.public = composite_public_from_seed(seed)
        else:
            assert algorithm == SIGNING_SLH_DSA
            self.public = recovery_public_from_seed(seed)
        self.key_id = key_id(algorithm, self.public)

    def commitment(self) -> bytes:
        """`SHA-256("SCP-PREROTATION-COMMITMENT-V1:" ‖ public key)` over the
        48-byte SLH-DSA key, with no length prefix (§9.7.4.2 definitions)."""
        assert self.algorithm == SIGNING_SLH_DSA
        return sha256(PREROTATION_SEPARATOR + self.public)


def composite_key(label: str) -> FixtureKey:
    return FixtureKey(label, SIGNING_COMPOSITE)


def recovery_key(label: str) -> FixtureKey:
    return FixtureKey(label, SIGNING_SLH_DSA)


def snapshot_entry(
    entry_key_id: bytes,
    role: int,
    condition: int = CONDITION_CURRENT,
    custody: int = CUSTODY_PASSKEY,
    algorithm: int = KEY_ALGORITHM_BYTE_COMPOSITE,
    compromised_from: int = 0,
    wrap_key_id: bytes | None = None,
) -> bytes:
    """One key entry in the snapshot's own order: `key_id`, role, condition,
    `compromised_from`, custody type, key algorithm, then a `Host` entry's
    `host_wrap_key_id`. 44 bytes, 76 for a `Host` entry."""
    assert len(entry_key_id) == 32
    assert (role == ROLE_HOST) == (wrap_key_id is not None)
    assert (condition == CONDITION_COMPROMISED) or compromised_from == 0
    assert (role == ROLE_DEVICE) == (algorithm == KEY_ALGORITHM_BYTE_MLKEM)
    entry = (
        entry_key_id
        + u8(role)
        + u8(condition)
        + u64(compromised_from)
        + u8(custody)
        + u8(algorithm)
        + (wrap_key_id or b"")
    )
    assert len(entry) == (76 if wrap_key_id is not None else 44)
    return entry


def key_state_snapshot(root_threshold: int, entries: list[bytes]) -> bytes:
    """Field 10: the root threshold, the counted key list, the service-key
    role `Active`, and the all-zero delegator of a non-delegated identity."""
    assert root_threshold > 0
    return (
        u32(root_threshold)
        + u32(len(entries))
        + b"".join(entries)
        + u8(ROLE_ACTIVE)
        + ZERO32
    )


def fixes_commitment(members: list[tuple[FixtureKey, int]], next_threshold: int) -> bytes:
    """Field 12 fixing a commitment list: `0x01`, the count, per member its
    commitment, custody type and key algorithm, then the next threshold."""
    assert members and 0 < next_threshold <= len(members)
    return (
        u8(CONTINUATION_COMMITMENT)
        + u32(len(members))
        + b"".join(
            key.commitment() + u8(custody) + u8(KEY_ALGORITHM_BYTE_SLH_DSA)
            for key, custody in members
        )
        + u32(next_threshold)
    )


def key_event_seal(digest: bytes) -> bytes:
    return sha256(KEL_SEAL_SEPARATOR + digest)


class KeyEvent:
    """One key event: fields 1 to 12, field 13's installed keys, and the
    algorithm of every index its signer groups name, in group order."""

    def __init__(
        self,
        kind: int,
        identifier: bytes,
        sequence: int,
        predecessor: bytes,
        standing_root: int,
        groups: list[list[tuple[int, int]]],
        revealed: list[FixtureKey],
        root_set: tuple[list[FixtureKey], int] | None,
        snapshot: bytes | None,
        seals: list[bytes],
        continuation: bytes | None,
        installed: list[FixtureKey],
    ) -> None:
        assert len(identifier) == 32 and len(predecessor) == 32
        assert all(key.algorithm == SIGNING_SLH_DSA for key in revealed)
        assert all(key.algorithm == SIGNING_COMPOSITE for key in installed)
        root_field = SENTINEL
        if root_set is not None:
            members, threshold = root_set
            assert members and 0 < threshold <= len(members)
            root_field = (
                u32(len(members)) + b"".join(key.key_id for key in members) + u32(threshold)
            )
        self.head = (
            u8(kind)  # 1. event_type
            + identifier  # 2. identifier
            + u64(sequence)  # 3. sequence
            + predecessor  # 4. predecessor_digest
            + u8(standing_root)  # 5. standing_root
            # 6. each group's index list, then 7. each group's algorithm list.
            + b"".join(u32(len(group)) + bytes(i for i, _ in group) for group in groups)
            + b"".join(u32(len(group)) + bytes(a for _, a in group) for group in groups)
            + u32(len(revealed))  # 8. revealed keys
            + b"".join(key.public for key in revealed)
            + root_field  # 9. installed root set and its threshold
            + (SENTINEL if snapshot is None else snapshot)  # 10. key-state snapshot
            + u32(len(seals))  # 11. key-event seals
            + b"".join(seals)
            + (SENTINEL if continuation is None else continuation)  # 12. continuation
        )
        self.installed = installed
        self.field_13 = u32(len(installed)) + b"".join(key.public for key in installed)
        self.signed = KEL_EVENT_SEPARATOR + self.head + self.field_13
        self.digest = sha256(self.signed)
        self.encoded_len = len(self.signed) + sum(
            SIGNATURE_LEN[algorithm] for group in groups for _, algorithm in group
        )
        assert self.encoded_len <= MAX_EVENT_BYTES, self.encoded_len

    def identifier(self) -> bytes:
        """R13's identifier, `SHA-256("SCP-KEL-ID-V1:" ‖ signed preimage)`;
        only an inception derives one."""
        assert self.head[0] == KIND_INCEPTION
        return sha256(KEL_ID_SEPARATOR + self.signed)


def emit_key_event(label: str, event: KeyEvent, installed_names: list[str]) -> None:
    """The values spec 25 prints for one event: fields 1 to 12 in full,
    field 13 by its length, the `key_id` of each key it carries and its
    SHA-256, then the signed preimage's length and digest and the encoded
    length §9.18.17 bounds."""
    assert len(installed_names) == len(event.installed)
    emit(f"{label}.fields_1_12_len", len(event.head))
    emit_hex(f"{label}.fields_1_12", event.head)
    emit(f"{label}.field_13_len", len(event.field_13))
    for name, key in zip(installed_names, event.installed):
        emit(f"{label}.field_13.{name}", key.label)
    if event.installed:
        emit_hex(f"{label}.field_13_sha256", sha256(event.field_13))
    else:
        emit_hex(f"{label}.field_13", event.field_13)
    emit(f"{label}.signed_preimage_len", len(event.signed))
    emit_hex(f"{label}.preimage_digest", event.digest)
    emit(f"{label}.encoded_len", event.encoded_len)


def emit_fixture_key(label: str, key: FixtureKey) -> None:
    emit(f"{label}.seed_label", key.label)
    emit_hex(f"{label}.key_id", key.key_id)


# Vector 41's identity: a 1-of-1 root, one `#active` key and a 1-of-1 next
# set, every key held as a passkey.
V41_ROOT = "scp-25-v41-root"
V41_ACTIVE = "scp-25-v41-active"
V41_NEXT = "scp-25-v41-next"
# Vector 50's `#active` successor and the event digest it seals.
V50_ACTIVE = "scp-25-v50-active"
SEALED_EVENT_DIGEST = sha256(b"scp-25-sealed-delegate-event")
# Vector 114's two host keys, and the fixture ids no key stands behind: the
# second host's wrapping key and the member device's wrapping key.
V114_HOST_ADMIN = "scp-25-v114-host-admin"
V114_HOST_MEMBER = "scp-25-v114-host-member"
V114_WRAP_MEMBER_LABEL = b"scp-25-v114-host-wrap-member"
V114_DEVICE_LABEL = b"scp-25-v114-device-wrap"


def vector_155_wrapping_key_id() -> bytes:
    """Vector 155's `wrapping_key_id`, over Vector 154's MLKEM1024-P384
    `pkRm`: `SHA-256("SCP-WRAPPING-KEY-ID-V1:" ‖ BE16(0x0051) ‖ pkRm)` (§9.5)."""
    pk_rm = published_field(
        VECTOR_154_PUBLISHED,
        "pkRm",
        "2fa438cda8bdfa993e8286a31a3c7d90766dacd114131cd5dfecf466eab936e3",
        False,
    )
    return sha256(b"SCP-WRAPPING-KEY-ID-V1:" + (0x0051).to_bytes(2, "big") + pk_rm)


class Vector41:
    """Vector 41's keys, inception, digest and identifier, which every
    vector that extends the identity reads."""

    def __init__(self) -> None:
        self.root = composite_key(V41_ROOT)
        self.active = composite_key(V41_ACTIVE)
        self.next = recovery_key(V41_NEXT)
        self.entries = [
            snapshot_entry(self.root.key_id, ROLE_ROOT),
            snapshot_entry(self.active.key_id, ROLE_ACTIVE),
        ]
        self.inception = KeyEvent(
            KIND_INCEPTION,
            ZERO32,
            0,
            ZERO32,
            STANDING_ROOT_ABSENT,
            [[(0, SIGNING_COMPOSITE)]],
            [],
            ([self.root], 1),
            key_state_snapshot(1, self.entries),
            [],
            fixes_commitment([(self.next, CUSTODY_PASSKEY)], 1),
            [self.root, self.active],
        )
        self.digest = self.inception.digest
        self.identifier = self.inception.identifier()

    def key_state(self, entries: list[bytes], seals: list[bytes], installed: list[FixtureKey]):
        """A `KeyState` at sequence 1, signed by root index 0."""
        return KeyEvent(
            KIND_KEY_STATE,
            self.identifier,
            1,
            self.digest,
            STANDING_ROOT_ABSENT,
            [[(0, SIGNING_COMPOSITE)]],
            [],
            None,
            key_state_snapshot(1, entries),
            seals,
            None,
            installed,
        )

    def rollover(self, continuation: bytes) -> KeyEvent:
        """A `CommitmentRollover` at sequence 1: the reveal group naming
        commitment 0 with Vector 41's next key, then the standing-root group
        naming root index 0."""
        return KeyEvent(
            KIND_COMMITMENT_ROLLOVER,
            self.identifier,
            1,
            self.digest,
            STANDING_ROOT_ABSENT,
            [[(0, SIGNING_SLH_DSA)], [(0, SIGNING_COMPOSITE)]],
            [self.next],
            None,
            None,
            [],
            continuation,
            [],
        )

    def recovery(self, standing_root: int, name: str) -> tuple[KeyEvent, dict[str, FixtureKey]]:
        """A `RootRecovery` at sequence 1 that reveals Vector 41's next key,
        installs the 1-of-1 K′ `scp-25-<name>-root` and the `#active` key
        `scp-25-<name>-active`, drops Vector 41's root and `#active`
        `Superseded`, and commits to `scp-25-<name>-next`."""
        keys = {
            "root": composite_key(f"scp-25-{name}-root"),
            "active": composite_key(f"scp-25-{name}-active"),
            "next": recovery_key(f"scp-25-{name}-next"),
        }
        groups = [[(0, SIGNING_SLH_DSA)], [(0, SIGNING_COMPOSITE)]]
        if standing_root == STANDING_ROOT_COSIGNS:
            groups.append([(0, SIGNING_COMPOSITE)])
        entries = [
            snapshot_entry(keys["root"].key_id, ROLE_ROOT),
            snapshot_entry(keys["active"].key_id, ROLE_ACTIVE),
            snapshot_entry(self.root.key_id, ROLE_ROOT, CONDITION_SUPERSEDED),
            snapshot_entry(self.active.key_id, ROLE_ACTIVE, CONDITION_SUPERSEDED),
        ]
        event = KeyEvent(
            KIND_ROOT_RECOVERY,
            self.identifier,
            1,
            self.digest,
            standing_root,
            groups,
            [self.next],
            ([keys["root"]], 1),
            key_state_snapshot(1, entries),
            [],
            fixes_commitment([(keys["next"], CUSTODY_PASSKEY)], 1),
            [keys["root"], keys["active"]],
        )
        return event, keys


# Set by emit_key_events(). Readers of Vector 41's digest and identifier that
# take no argument: §25.23's emit_key_positions (Vector 80), §25.28's
# emit_push_signing_bytes (Vector 70) and Vector 118's address records.
INCEPTION_DIGEST = b""
INCEPTION_IDENTIFIER = b""


def emit_key_events() -> Vector41:
    section("§25.26 Post-quantum key events")
    v41 = Vector41()
    global INCEPTION_DIGEST, INCEPTION_IDENTIFIER
    INCEPTION_DIGEST = v41.digest
    INCEPTION_IDENTIFIER = v41.identifier

    # --- Vector 41: the inception. ---
    emit_fixture_key("vector_41.root", v41.root)
    emit_fixture_key("vector_41.active", v41.active)
    emit_fixture_key("vector_41.next", v41.next)
    emit_hex("vector_41.next_public_key", v41.next.public)
    emit_hex("vector_41.prerotation_commitment", v41.next.commitment())
    emit_key_event("vector_41", v41.inception, ["root", "active"])
    emit_hex("vector_41.identifier", v41.identifier)
    emit_hex("vector_41.routing_id", sha256(b"scp:did:" + v41.identifier))
    emit_hex("vector_41.routing_id_svc", sha256(b"scp:svc:" + v41.identifier))
    # Fields 5, 8 and 11 are sentinels: one 0x00 byte, then BE32(0) twice.
    head = v41.inception.head
    assert head[73] == STANDING_ROOT_ABSENT

    # --- Vector 50: a `KeyState` that rotates `#active` and seals one event. ---
    active_50 = composite_key(V50_ACTIVE)
    seal = key_event_seal(SEALED_EVENT_DIGEST)
    event_50 = v41.key_state(
        [
            snapshot_entry(v41.root.key_id, ROLE_ROOT),
            snapshot_entry(active_50.key_id, ROLE_ACTIVE),
            snapshot_entry(v41.active.key_id, ROLE_ACTIVE, CONDITION_SUPERSEDED),
        ],
        [seal],
        [active_50],
    )
    emit_fixture_key("vector_50.active", active_50)
    emit_hex("vector_50.sealed_event_digest", SEALED_EVENT_DIGEST)
    emit_hex("vector_50.key_event_seal", seal)
    emit_key_event("vector_50", event_50, ["active"])
    # Field 9 and field 12 are each the four bytes BE32(0): field 9 carries no
    # trailing threshold and field 12 is never the one byte 0x00.
    # Fields 1 to 5 take 74 bytes and the one root group's two lists 10, so
    # field 8 starts at byte 84 and field 9 at byte 88.
    assert event_50.head[84:92] == SENTINEL * 2
    assert event_50.head.endswith(seal + SENTINEL)

    emit_custody_registry(v41)
    emit_host_key_state(v41)
    return v41


# --- §25.26 Vector 51: one key entry per registered `CustodyType` value ---
#
# `CustodyType`'s nine values are registered bytes (§9.7.4.2 definitions), and
# the byte rides in every key entry of the snapshot, inside the inception
# preimage the identifier digests: two bindings numbering the nine differently
# derive two identifiers for one identity. This identity carries a 1-of-8
# root whose members take the values 0x01 to 0x08 and an `#active` key in
# `Software` (0x09), so its inception pins every byte.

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


def emit_custody_registry(v41: Vector41) -> None:
    roots = [composite_key(f"scp-25-v51-root-{index}") for index in range(8)]
    active = composite_key("scp-25-v51-active")
    rotated = composite_key("scp-25-v51-active-rotated")
    next_key = recovery_key("scp-25-v51-next")
    root_entries = [
        snapshot_entry(key.key_id, ROLE_ROOT, custody=CUSTODY_VALUES[index][1])
        for index, key in enumerate(roots)
    ]
    inception = KeyEvent(
        KIND_INCEPTION,
        ZERO32,
        0,
        ZERO32,
        STANDING_ROOT_ABSENT,
        [[(0, SIGNING_COMPOSITE)]],
        [],
        (roots, 1),
        key_state_snapshot(
            1, root_entries + [snapshot_entry(active.key_id, ROLE_ACTIVE, custody=CUSTODY_SOFTWARE)]
        ),
        [],
        fixes_commitment([(next_key, CUSTODY_PASSKEY)], 1),
        roots + [active],
    )
    identifier = inception.identifier()
    key_state = KeyEvent(
        KIND_KEY_STATE,
        identifier,
        1,
        inception.digest,
        STANDING_ROOT_ABSENT,
        [[(0, SIGNING_COMPOSITE)]],
        [],
        None,
        key_state_snapshot(
            1,
            root_entries
            + [
                snapshot_entry(rotated.key_id, ROLE_ACTIVE, custody=CUSTODY_SOFTWARE),
                snapshot_entry(
                    active.key_id, ROLE_ACTIVE, CONDITION_SUPERSEDED, custody=CUSTODY_SOFTWARE
                ),
            ],
        ),
        [],
        None,
        [rotated],
    )
    # Entry i of the inception snapshot carries custody byte i + 1, so each
    # registered value appears once. The snapshot starts after fields 1 to 9.
    snapshot_at = 1 + 32 + 8 + 32 + 1 + 5 + 5 + 4 + (4 + 8 * 32 + 4)
    for index, (_name, value) in enumerate(CUSTODY_VALUES):
        assert inception.head[snapshot_at + 8 + index * 44 + 42] == value, index
    assert v41.identifier != identifier
    emit("vector_51.root_set_size", len(roots))
    emit("vector_51.root_threshold", 1)
    for index, (name, value) in enumerate(CUSTODY_VALUES):
        key = roots[index] if index < 8 else active
        emit(f"vector_51.custody.{name}", f"0x{value:02x}")
        emit(f"vector_51.key.{name}", key.label)
        emit_hex(f"vector_51.key_id.{name}", key.key_id)
    emit_fixture_key("vector_51.next", next_key)
    emit_fixture_key("vector_51.rotated_active", rotated)
    names = [f"root_{index}" for index in range(8)] + ["active"]
    emit_key_event("vector_51.inception", inception, names)
    emit_hex("vector_51.identifier", identifier)
    emit_hex("vector_51.routing_id", sha256(b"scp:did:" + identifier))
    emit_key_event("vector_51", key_state, ["rotated_active"])


# --- §25.26 Vector 114: a `KeyState` listing two `Host` entries and a
# `Device` entry ---
#
# Vector 41's root member and `#active` stay `Current`; the event installs two
# host keys, each with its host wrapping key's `wrapping_key_id`, then one
# member device's `Device` entry. Field 13 carries the two host keys and no
# key for the `Device` entry.


def emit_host_key_state(v41: Vector41) -> None:
    hosts = [composite_key(V114_HOST_ADMIN), composite_key(V114_HOST_MEMBER)]
    wraps = [vector_155_wrapping_key_id(), sha256(V114_WRAP_MEMBER_LABEL)]
    device = sha256(V114_DEVICE_LABEL)
    host_entries = [
        snapshot_entry(key.key_id, ROLE_HOST, wrap_key_id=wrap) for key, wrap in zip(hosts, wraps)
    ]
    device_entry = snapshot_entry(device, ROLE_DEVICE, algorithm=KEY_ALGORITHM_BYTE_MLKEM)
    event = v41.key_state(v41.entries + host_entries + [device_entry], [], hosts)
    for name, key, wrap, entry in zip(("admin", "member"), hosts, wraps, host_entries):
        emit_fixture_key(f"vector_114.host_{name}", key)
        emit_hex(f"vector_114.host_wrap_key_id_{name}", wrap)
        emit_hex(f"vector_114.host_entry_{name}", entry)
    emit_hex("vector_114.device_wrapping_key_id", device)
    emit_hex("vector_114.device_entry", device_entry)
    emit_key_event("vector_114", event, ["host_admin", "host_member"])

    # --- Vector 165: the admin host key's fingerprint (`05-contexts.md`
    # §5.16.5), listed by Vector 41's identity. ---
    preimage = HOST_KEY_FINGERPRINT_SEPARATOR + v41.identifier + hosts[0].key_id + wraps[0]
    assert len(preimage) == 28 + 96
    section("§25.26 Vector 165 host key fingerprint")
    emit_hex("vector_165.operator", v41.identifier)
    emit_hex("vector_165.host_key_id", hosts[0].key_id)
    emit_hex("vector_165.host_wrap_key_id", wraps[0])
    emit("vector_165.preimage_len", len(preimage))
    emit_hex("vector_165.preimage", preimage)
    emit_hex("vector_165.fingerprint", sha256(preimage)[:20])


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


def emit_commitment_and_service_record(v41: Vector41) -> None:
    section("§25.28 Pre-rotation commitment and service record")

    # --- Vector 47: the pre-rotation commitment over two distinct keys. ---
    # The commitment is SHA-256 over the separator and one 48-byte
    # SLH-DSA-SHA2-192s public key carrying no length prefix (§9.7.4.2
    # definitions): Vector 41's next key, then Vector 53's.
    keys = (("vector_47a", v41.next), ("vector_47b", recovery_key("scp-25-v53-next")))
    for label, key in keys:
        preimage = PREROTATION_SEPARATOR + key.public
        assert len(preimage) == 30 + RECOVERY_PUBLIC_KEY_LEN
        emit(f"{label}.seed_label", key.label)
        emit_hex(f"{label}.pre_rotation_public_key", key.public)
        emit(f"{label}.preimage_len", len(preimage))
        emit_hex(f"{label}.preimage", preimage)
        emit_hex(f"{label}.commitment", key.commitment())
    assert keys[0][1].commitment() != keys[1][1].commitment(), "vector_47: two commitments"

    # --- Vector 48: a service record over Vector 41's identifier. ---
    # The signature is the composite signature of Vector 41's `#active` key,
    # the key `service_key_role` designates, over the whole preimage under
    # `SCP-ACTIVE-SIGNATURE-V1` (`03-identity.md` §3.10.13, §9.5); the record
    # is no key event.
    identifier = v41.identifier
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
    preimage = canonical_preimage(SERVICE_RECORD_SEPARATOR, fields)
    emit("vector_48.preimage_len", len(preimage))
    emit_hex("vector_48.preimage", preimage)
    emit_hex("vector_48.canonical_hash", sha256(preimage))
    emit_composite_signature(
        "vector_48",
        composite_signing_key(sha256(V41_ACTIVE.encode())),
        preimage,
        CONTEXT_ACTIVE,
    )
    emit("vector_48.object_bytes", len(fields) + SIGNATURE_LEN[SIGNING_COMPOSITE])


# --- §25.29 reveal-authorized events, one R6 ranking, and the text form ---
#
# Every event below extends Vector 41's identity at sequence 1, so the standing
# commitment each reveal consumes is the one Vector 41's inception fixed, over
# Vector 41's next key, and the standing root at each event's predecessor is
# Vector 41's one-member root.

# Vector 69's `Compromised{from: N}` position: the event's own sequence, the
# largest N R8 admits on an event at sequence 1.
COMPROMISED_FROM = 1


def emit_reveal_ranking_and_text_form(v41: Vector41) -> dict[str, KeyEvent]:
    section(
        "§25.29 Reveal-authorized events, an R6 ranking, and the identifier's text form"
    )
    identifier = v41.identifier
    standing = v41.next.commitment()

    # --- Vector 53: a `CommitmentRollover`. ---
    next_53 = recovery_key("scp-25-v53-next")
    event_53 = v41.rollover(fixes_commitment([(next_53, CUSTODY_PASSKEY)], 1))
    emit_hex("vector_53.identifier", identifier)
    emit_hex("vector_53.predecessor_digest", v41.digest)
    emit_hex("vector_53.consumed_commitment", standing)
    emit_fixture_key("vector_53.next", next_53)
    emit_hex("vector_53.next_commitment", next_53.commitment())
    emit_key_event("vector_53", event_53, [])

    # --- Vectors 54 and 55: a `RootRecovery` under each declaration. ---
    event_54, keys_54 = v41.recovery(STANDING_ROOT_COSIGNS, "v54")
    event_55, keys_55 = v41.recovery(STANDING_ROOT_LOST, "v55")
    for label, event, keys in (("vector_54", event_54, keys_54), ("vector_55", event_55, keys_55)):
        for name in ("root", "active", "next"):
            emit_fixture_key(f"{label}.{name}", keys[name])
        emit_hex(f"{label}.next_commitment", keys["next"].commitment())
        emit_key_event(label, event, ["root", "active"])
    # Under `Lost` the event names two groups and carries one composite
    # signature fewer.
    assert event_54.encoded_len - event_55.encoded_len == len(event_54.signed) - len(
        event_55.signed
    ) + SIGNATURE_LEN[SIGNING_COMPOSITE]

    # --- Vector 56: R6 ranks Vector 54's suffix 1 and Vector 55's suffix 2. ---
    # Each suffix's first event reveals the standing commitment. Vector 54's
    # names a standing-root group, which root index 0, Vector 41's root, signs;
    # Vector 55 declares `Lost` and names none.
    emit_hex("vector_56.shared_prefix_head", v41.digest)
    emit_hex("vector_56.standing_commitment", standing)
    emit_hex("vector_56.suffix_a_head", event_54.digest)
    emit("vector_56.suffix_a_rank", 1)
    emit_hex("vector_56.suffix_b_head", event_55.digest)
    emit("vector_56.suffix_b_rank", 2)
    emit_hex("vector_56.winner", event_54.digest)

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
    event_68 = v41.rollover(u8(CONTINUATION_ABANDONS))
    assert event_68.head == event_53.head[: -len(fixes_commitment([(next_53, 1)], 1))] + b"\x00"
    emit_hex("vector_68.consumed_commitment", standing)
    emit("vector_68.continuation", f"0x{CONTINUATION_ABANDONS:02x}")
    emit_key_event("vector_68", event_68, [])

    # --- Vector 69: a `KeyState` carrying `Compromised{from: 1}`. ---
    active_69 = composite_key("scp-25-v69-active")
    compromised = snapshot_entry(
        v41.active.key_id,
        ROLE_ACTIVE,
        CONDITION_COMPROMISED,
        compromised_from=COMPROMISED_FROM,
    )
    event_69 = v41.key_state(
        [
            snapshot_entry(v41.root.key_id, ROLE_ROOT),
            snapshot_entry(active_69.key_id, ROLE_ACTIVE),
            compromised,
        ],
        [],
        [active_69],
    )
    emit_fixture_key("vector_69.active", active_69)
    emit("vector_69.compromised_from", COMPROMISED_FROM)
    emit_hex("vector_69.compromised_entry", compromised)
    emit_key_event("vector_69", event_69, ["active"])
    return {"rollover": event_53, "recovery": event_54}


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


def _gf128_table(h: int) -> list[list[int]]:
    """h times every value of each byte of a block, for _gf128_mul."""
    r = 0xE1 << 120
    shifted = []
    for _ in range(128):
        shifted.append(h)
        h = (h >> 1) ^ r if h & 1 else h >> 1
    table = []
    for byte in range(16):
        products = [0]
        # The top bit of a byte is its lowest power of x, so it comes last.
        for bit in reversed(shifted[8 * byte : 8 * byte + 8]):
            products += [product ^ bit for product in products]
        table.append(products)
    return table


def _gf128_mul(table: list[list[int]], y: int) -> int:
    """y times the h of _gf128_table(h)."""
    z = 0
    for products, byte in zip(table, y.to_bytes(16, "big")):
        z ^= products[byte]
    return z


def _aes_gcm_core(
    key: bytes, nonce: bytes, data: bytes, aad: bytes, decrypt: bool
) -> tuple[bytes, bytes]:
    """GCM (NIST SP 800-38D) under AES-128 or AES-256, 96-bit nonce. Returns
    the counter-mode output and the tag over the ciphertext."""
    assert len(nonce) == 12
    rk = _aes128_expand(key) if len(key) == 16 else _aes256_expand(key)
    h = _gf128_table(int.from_bytes(aes128_encrypt_block(rk, bytes(16)), "big"))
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
        ghash = _gf128_mul(h, ghash ^ int.from_bytes(padded[i : i + 16], "big"))
    lengths = (8 * len(aad)).to_bytes(8, "big") + (8 * len(ciphertext)).to_bytes(
        8, "big"
    )
    ghash = _gf128_mul(h, ghash ^ int.from_bytes(lengths, "big"))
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
# Vector 66 derives the participation signer's 32-byte `signer_seed` from a
# seed and a context id, and the composite key §9.5 "Keys from seeds" derives
# from it (PQ-014 criterion 4). Vector 67 seals the seed with RFC 9180 HPKE
# base mode, MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM (§9.5), to the
# MLKEM1024-P384 key whose 32-byte seed is §25.2's reference scalar, under the
# encapsulation randomness `00` through `4f`, so the bytes reproduce. The AAD
# is empty.
# ---------------------------------------------------------------------------

PARTICIPATION_SEED = bytes(range(32))
PARTICIPATION_CONTEXT_ID = b"context-alpha"
PARTICIPATION_SIGNER_SALT_LABEL = b"SCP-PARTICIPATION-SIGNER-V1"
PARTICIPATION_SIGNER_INFO_PREFIX = b"scp-participation-signer:"
PARTICIPATION_SEED_WRAP_INFO_PREFIX = b"scp-participation-seed-wrap:"
PARTICIPATION_WRAP_RANDOMNESS = bytes(range(80))
# RFC 9180 DHKEM(P-256) suite labels, which the §25.38 join-key seal still
# reads.
HPKE_SUITE_KEM = b"KEM" + u16(0x0010)
HPKE_SUITE = b"HPKE" + u16(0x0010) + u16(0x0001) + u16(0x0001)


def hpke_labeled_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hkdf_extract(salt, b"HPKE-v1" + suite + label + ikm)


def hpke_labeled_expand(
    suite: bytes, prk: bytes, label: bytes, info: bytes, length: int
) -> bytes:
    return hkdf_expand(prk, u16(length) + b"HPKE-v1" + suite + label + info, length)


def participation_signer_seed(seed: bytes, context_id: bytes) -> tuple[bytes, bytes]:
    """§7.3.2.1: `prk` and the 32-byte `signer_seed`, HKDF over SHA-256."""
    salt = sha256(PARTICIPATION_SIGNER_SALT_LABEL)
    prk = hkdf_extract(salt, seed)
    return prk, hkdf_expand(prk, PARTICIPATION_SIGNER_INFO_PREFIX + context_id, 32)


def emit_participation_seed() -> None:
    section("§25.32 Participation signer derivation and seed wrap")
    salt = sha256(PARTICIPATION_SIGNER_SALT_LABEL)
    info = PARTICIPATION_SIGNER_INFO_PREFIX + PARTICIPATION_CONTEXT_ID
    prk, signer_seed = participation_signer_seed(PARTICIPATION_SEED, PARTICIPATION_CONTEXT_ID)
    assert len(info) == 38
    signer = composite_signing_key(signer_seed)
    emit_hex("vector_66.seed", PARTICIPATION_SEED)
    emit_hex("vector_66.salt", salt)
    emit_hex("vector_66.info", info)
    emit_hex("vector_66.prk", prk)
    emit_hex("vector_66.signer_seed", signer_seed)
    emit("vector_66.signer_public_key_len", len(signer.public))
    emit_hex("vector_66.signer_public_key_sha256", sha256(signer.public))
    emit_hex("vector_66.signer_p384_point", signer.public[2592:])
    emit_hex("vector_66.signer_key_id", signer.key_id)
    other = composite_signing_key(
        participation_signer_seed(PARTICIPATION_SEED, b"context-beta")[1]
    )
    assert other.public != signer.public, "vector_66: one seed under two contexts"

    wrap_info = PARTICIPATION_SEED_WRAP_INFO_PREFIX + PARTICIPATION_CONTEXT_ID
    assert len(wrap_info) == 41
    recipient = HybridKemKey(REF_KEY_1.private_bytes)
    enc, ciphertext = hpke_pq_seal(
        recipient.public, PARTICIPATION_WRAP_RANDOMNESS, wrap_info, b"", PARTICIPATION_SEED
    )
    assert len(enc) == 1665 and len(ciphertext) == 48
    assert hpke_pq_open(recipient, enc, wrap_info, b"", ciphertext) == PARTICIPATION_SEED
    emit_hex("vector_67.recipient_seed", recipient.seed)
    emit_hex("vector_67.recipient_public_key_sha256", sha256(recipient.public))
    emit_hex("vector_67.randomness", PARTICIPATION_WRAP_RANDOMNESS)
    emit_hex("vector_67.info", wrap_info)
    emit("vector_67.enc_len", len(enc))
    emit_hex("vector_67.enc_sha256", sha256(enc))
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
    integers each take 2 bytes, a zero 32-byte `signature_digest`, and
    `signing_key_id` `"#active"`."""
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
            mp_bin(bytes(32)),
            mp_str("#active"),
            mp_bin(bytes(32)),
        ]
    )

    def leaves_array(count: int) -> bytes:
        return mp_array([mp_bin(leaf)] * count)

    fits = leaves_array(MAX_KEY_ADVANCES_PER_COMMIT)
    also_fits = leaves_array(MAX_KEY_ADVANCES_PER_COMMIT + 1)
    over = leaves_array(MAX_KEY_ADVANCES_PER_COMMIT + 2)
    # Fourteen leaves fit `MAX_GOVERNANCE_LEAF_BYTES` and fifteen do not;
    # `MAX_KEY_ADVANCES_PER_COMMIT` stays 13 (§9.18.17).
    assert len(also_fits) <= MAX_GOVERNANCE_LEAF_BYTES < len(over)
    emit("vector_80.largest_payload_len", len(payload))
    emit_hex("vector_80.largest_payload_sha256", sha256(payload))
    emit("vector_80.largest_leaf_len", len(leaf))
    emit_hex("vector_80.largest_leaf_sha256", sha256(leaf))
    emit("vector_80.largest_leaves_13_len", len(fits))
    emit("vector_80.largest_leaves_14_len", len(also_fits))
    emit("vector_80.largest_leaves_15_len", len(over))


def key_event_frame_head(identifier: bytes, sequence: int, signed: bytes) -> bytes:
    """The bytes of a one-event key-event frame (§9.10.12) before its event's
    signed preimage: version 2, the 32-byte identifier, the first and last
    sequence, the event count 1, then BE32(len(signed preimage))."""
    assert len(identifier) == 32
    return (
        u8(KEY_EVENT_FRAME_VERSION)
        + identifier
        + u64(sequence)
        + u64(sequence)
        + u32(1)
        + u32(len(signed))
    )


def key_event_frame_len(event: KeyEvent) -> int:
    """A one-event frame's length: its 57-byte head, then the event's signed
    preimage and its signature field, whose sum is the encoded length."""
    return len(key_event_frame_head(ZERO32, 1, event.signed)) + event.encoded_len


def emit_key_positions(branches: dict[str, KeyEvent]) -> dict:
    section("§25.23 Vector 80 key positions, KeyHistoryAdvance bodies, KeyPositionRecorded")
    identifier = INCEPTION_IDENTIFIER
    identifier_text = scp_text_form(identifier)
    fork_point = INCEPTION_DIGEST

    # --- Vector 80: the two branch events and their frames. ---
    # Vector 53's rollover and Vector 54's `RootRecovery{CoSigns}` each name a
    # group that root index 0, Vector 41's root, signs, so R6 ranks both 1
    # and the position holds both heads.
    rollover, recovery = branches["rollover"], branches["recovery"]
    d53, d54 = rollover.digest, recovery.digest
    emit("vector_80.identifier_text", identifier_text)
    emit_hex("vector_80.fork_point_digest", fork_point)
    emit_hex("vector_80.branch_rollover_digest", d53)
    emit_hex("vector_80.branch_recovery_digest", d54)
    for name, event in (("rollover", rollover), ("recovery", recovery)):
        head = key_event_frame_head(identifier, 1, event.signed)
        emit_hex(f"vector_80.frame_{name}_head", head)
        emit(f"vector_80.frame_{name}_len", key_event_frame_len(event))

    # A KeyHistoryAdvance: its one field, the frame, BE32-prefixed.
    emit("vector_80.advance_len", 4 + key_event_frame_len(rollover))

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
        "branches": sorted([(d53, rollover), (d54, recovery)], key=lambda pair: pair[0]),
    }


# ---------------------------------------------------------------------------
# §25.39 Vector 150: a join bundle's `contested_branches` (`05-contexts.md`
# §5.12.3.1): Vector 80's Contested position, whose two branches are one frame
# each from the fork point at Vector 41's inception.
# ---------------------------------------------------------------------------


def emit_contested_branches(key_positions: dict) -> None:
    """The field is, for each Contested position, BE32(len(identifier text))
    ‖ identifier text, BE32(b), and each branch as BE32(f) and f
    length-prefixed key-event frames; empty when none is Contested. Each
    frame ends in a hedged signature field, so the vector fixes the field's
    head up to the first frame's bytes, and its length."""
    section("§25.39 Vector 150 Contested branch frames")
    text = key_positions["identifier_text"]
    branches = key_positions["branches"]
    frames = [key_event_frame_len(event) for _, event in branches]
    head = var_field(text) + u32(len(branches)) + u32(1) + u32(frames[0])
    for index, (digest, _) in enumerate(branches):
        emit_hex(f"vector_150.branch_{index}_head", digest)
    emit_hex("vector_150.contested_branches_head", head)
    emit(
        "vector_150.contested_branches_len",
        len(var_field(text)) + 4 + sum(4 + 4 + frame for frame in frames),
    )


# --- §25.34 Vector 83: the custody-reachability probe ---
#
# 09-security-model.md §9.7.4.1 item 5, step d: the member signs the 53 bytes
# "SCP-CUSTODY-PROBE-V1:" || nonce, unhashed, under its key's key-event
# context, and the signature verifies against the key the commitment covers.
CUSTODY_PROBE_SEPARATOR = b"SCP-CUSTODY-PROBE-V1:"


def emit_custody_probe() -> None:
    section("§25.34 Vector 83 custody-reachability probe")
    assert len(CUSTODY_PROBE_SEPARATOR) == 21, "vector_83: separator length"
    assert not CUSTODY_PROBE_SEPARATOR.startswith(KEL_EVENT_SEPARATOR)
    assert not KEL_EVENT_SEPARATOR.startswith(CUSTODY_PROBE_SEPARATOR)
    for label, nonce in (
        ("vector_83a", bytes(range(32))),
        ("vector_83b", bytes([0x5A]) * 32),
    ):
        message = CUSTODY_PROBE_SEPARATOR + nonce
        assert len(message) == 53, f"{label}: message length"
        emit_hex(f"{label}.nonce", nonce)
        emit_hex(f"{label}.message", message)


# --- §25.35 Vectors 84-88: device attestation (`09-security-model.md` §9.3.1) ---
#
# Vector 84 is the binding digest D and the tag T, Vector 85 the assertion
# digest A, Vector 86 the policy digest P, Vector 87 the Play Integrity verdict
# preimage, its digest, the verifier's composite signature and the 4,844-byte
# verdict, and Vector 88 the SHA-256 fingerprint of Apple's App Attestation
# Root CA certificate. Each preimage is built here from §9.3.1's byte layout
# with this file's own SHA-256 and composite signer, and shares no code with
# the Rust reader.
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
    emit_hex("vector_87.token_sha256", sha256(token))
    emit_hex("vector_87.package_hash", package_hash)
    emit_hex("vector_87.verdict_preimage", verdict_preimage)
    emit_hex("vector_87.verdict_digest", verdict_digest)
    # The verifier's `#active` key, §25.2's reference composite key 1, signs
    # the whole preimage under `SCP-ACTIVE-SIGNATURE-V1` (§9.5).
    signature = emit_composite_signature(
        "vector_87", composite_reference_key(1), verdict_preimage, CONTEXT_ACTIVE
    )
    verdict_head = (
        verifier_raw + package_hash + signing_cert + u64(token_issued_at) + u64(checked_at)
    )
    verdict = verdict_head + signature
    assert len(verdict_head) == 112 and len(verdict) == 4844, "vector_87: verdict length"
    emit_hex("vector_87.verdict_head", verdict_head)
    emit("vector_87.verdict_len", len(verdict))
    emit_hex("vector_87.verdict_sha256", sha256(verdict))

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
# §7.3.1.1 "The leaf bound", with `signing_key_id` "#ctx", 32 zero bytes as
# `signature_digest`, which name no signature, and 32 zero bytes as
# `key_state_head`.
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
            mp_bin(bytes(32)),
            mp_str("#ctx"),
            mp_bin(bytes(32)),
        ]
    )


RECORD_SIG_LEN = 32 + 32 + 32 + 4732

# The signatures of §25.37 to §25.39 that functions called more than once
# compute: each is signed once, under its label, and recorded for the
# fixture; the vector that prints it emits its lines with
# `emit_signature_lines`.
_FIXTURE_SIGNED: dict[str, tuple[bytes, bytes, bytes, bytes]] = {}


def fixture_signature(label: str, key: "CompositeKey", message: bytes, context: bytes) -> bytes:
    """The 4,732-byte field of `key`'s composite signature over `message`
    under `context`, `rnd` fixed by `label`, recorded for the fixture. A
    second call under `label` must name the same key, message and context,
    and returns the same field."""
    if label in _FIXTURE_SIGNED:
        public, message_hash, ctx, signature = _FIXTURE_SIGNED[label]
        assert (public, message_hash, ctx) == (key.public, sha256(message), context), (
            f"{label}: two signatures under one label"
        )
        return signature_field(signature)
    assert label not in _SIGNATURE_FIELDS, f"{label}: two signatures under one label"
    signature = key.sign(message, context, composite_rnd(label))
    _FIXTURE_SIGNED[label] = (key.public, sha256(message), context, signature)
    field = signature_field(signature)
    _SIGNATURE_FIELDS[label] = field
    return field


def composite_verifies(public: bytes, message: bytes, context: bytes, field: bytes) -> bool:
    """Whether the signature in `field` verifies over `message` under
    `context` and `public`, checked by the `cryptography` package."""
    from cryptography.exceptions import InvalidSignature

    length = int.from_bytes(field[:2], "big")
    m_prime = (
        COMPOSITE_PREFIX
        + COMPOSITE_LABEL
        + bytes([len(context)])
        + context
        + hashlib.sha512(message).digest()
    )
    try:
        _cross_check_composite(public, m_prime, field[2 : 2 + length])
    except InvalidSignature:
        return False
    return True


def emit_signature_lines(label: str) -> None:
    """The lines `emit_composite_signature` emits, for a signature
    `fixture_signature` made."""
    signature = _FIXTURE_SIGNED[label][3]
    emit(f"{label}.signature_len", len(signature))
    emit_hex(f"{label}.signature_der", signature[MLDSA87_SIGNATURE_LEN:])
    emit_hex(f"{label}.signature_field_sha256", sha256(signature_field(signature)))


def record_sig_preimage(record_digest: bytes, operator: bytes, host_key_id: bytes, head: bytes) -> bytes:
    """The preimage of `signer_digest` (`05-contexts.md` §5.16.5 "Record
    signature"), which the host key signs whole."""
    return b"SCP-CONTEXT-RECORD-SIG-V1:" + record_digest + operator + host_key_id + head


def record_sig(
    label: str, record_digest: bytes, operator: bytes, host: "CompositeKey", head: bytes
) -> bytes:
    """`operator ‖ host_key_id ‖ key_state_head ‖ signature`, 4,828 bytes:
    the host key's composite signature over the whole preimage of
    `signer_digest` under `SCP-HOST-SIGNATURE-V1` (§5.16.5, §9.5), its
    `rnd` fixed by `label`, recorded for the fixture (`fixture_signature`)."""
    preimage = record_sig_preimage(record_digest, operator, host.key_id, head)
    field = fixture_signature(label, host, preimage, CONTEXT_HOST)
    out = operator + host.key_id + head + field
    assert len(out) == RECORD_SIG_LEN
    return out


def wrapping_key_id(public: bytes) -> bytes:
    """`SHA-256("SCP-WRAPPING-KEY-ID-V1:" ‖ BE16(0x0051) ‖ public_key)` (§9.5)."""
    assert len(public) == HPKE_PUBLIC_KEY_LEN
    return sha256(b"SCP-WRAPPING-KEY-ID-V1:" + u16(0x0051) + public)


def ctx_host_key(role: str) -> "CompositeKey":
    """Vector 111's host key of the `role` operator: the composite key of the
    seed `SHA-256("SCP test vector host key <role>")` (§25.2 fixture)."""
    return composite_signing_key(fixture_digest(f"host key {role}"))


def ctx_host_wrap_key(role: str) -> "HybridKemKey":
    """Vector 111's host wrapping key of the `role` operator:
    `DeriveKeyPair(SHA-256("SCP test vector host wrap key <role>"))`."""
    return fixture_wrap_key(f"host wrap key {role}")


_FIXTURE_WRAP_KEYS: dict[str, "HybridKemKey"] = {}


def fixture_wrap_key(label: str) -> "HybridKemKey":
    """The MLKEM1024-P384 key `DeriveKeyPair(SHA-256("SCP test vector
    <label>"))`, built once per run."""
    if label not in _FIXTURE_WRAP_KEYS:
        _FIXTURE_WRAP_KEYS[label] = hybrid_key_from_ikm(fixture_digest(label))
    return _FIXTURE_WRAP_KEYS[label]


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


def outlet_header(outlet_id: str, name: str, signature_digest: bytes) -> bytes:
    """An `OutletRegistrationHeader` (`05-contexts.md` §5.4.1) of the admin
    operator's with `outlet_id`, `name` and `signature_digest`, SHA-256 of
    the registration body's 4,732-byte signature field; every other element
    is the genesis outlet's."""
    assert len(signature_digest) == 32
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
            mp_bin(signature_digest),
        ]
    )


def genesis_outlet_v3_digest(context_term: bytes) -> bytes:
    """The genesis outlet's V3 digest under `context_term` (`05-contexts.md`
    §5.4.1, "Signature scope"): SHA-256 of its V3 preimage."""
    return sha256(genesis_outlet_v3_preimage(context_term))


def genesis_outlet_v3_preimage(context_term: bytes) -> bytes:
    """The genesis outlet's V3 preimage under `context_term` (`05-contexts.md`
    §5.4.1), which the admin's `#active` key signs whole (§9.5)."""
    admin_text = scp_text_form(identifier_bytes(CTX_ADMIN))
    empty_array_hash = sha256(b"\x90")
    assert len(context_term) == 32
    return b"".join([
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
    ])


def genesis_outlet_term(unsigned_entries: list[bytes]) -> dict:
    """A genesis outlet's context term (`05-contexts.md` §5.4.1): `c_0` is the
    RFC 8785 form of the genesis `ContextParams` whose `outlets` are
    `unsigned_entries`, each header with its `signature_digest` replaced by
    32 zero bytes; `rest_digest_0` is `rest_digest` with `params_hash` replaced by
    SHA-256(`c_0`)."""
    for entry in unsigned_entries:
        assert entry[-34:-32] == b"\xc4\x20" and entry[-32:] == bytes(32)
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
    unsigned = outlet_header("kat-outlet", "KAT outlet", bytes(32))
    term = genesis_outlet_term([unsigned])
    preimage = genesis_outlet_v3_preimage(term["term"])
    digest = sha256(preimage)
    admin_key = vector_101_operators()[identifier_bytes(CTX_ADMIN)][1]
    signature = fixture_signature("vector_111.outlet", admin_key, preimage, CONTEXT_ACTIVE)
    header = outlet_header("kat-outlet", "KAT outlet", sha256(signature))
    assert header[:-32] == unsigned[:-32]
    return {
        "header": header,
        "preimage": preimage,
        "digest": digest,
        "signature": signature,
        **term,
    }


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
        identifier_bytes(CTX_ADMIN): (
            "admin", composite_reference_key(1), fixture_digest("admin genesis head"), 3
        ),
        identifier_bytes(CTX_MEMBER): (
            "member", composite_reference_key(2), fixture_digest("member genesis head"), 0
        ),
    }


CONTEXT_CREATED_AT = 1_700_000_000


def parse_genesis_record(record: bytes) -> dict:
    """Parse a genesis record from its bytes alone, as `05-contexts.md`
    §5.16.6 "Strict parsing" reads it: `operator_set`, whose `n` is bounded
    before any read by `n`; `genesis_rest` field by field; `n` signatures;
    and bytes after the last signature only when `pair_digest` is not zero,
    `n` is 1 and those bytes are exactly 4,764. Returns `operator_set`,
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
    signatures = take(SCP_SIGNATURE_BYTES * n, "signatures")
    tail = record[pos:]
    if tail:
        assert pair_digest != bytes(32) and n == 1 and len(tail) == 32 + SCP_SIGNATURE_BYTES, (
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
        assert len(parsed["tail"]) == 32 + SCP_SIGNATURE_BYTES, "standing pair: id_lo is not an operator, so the record needs a consent tail"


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
    # Each operator's `#active` key signs the whole preimage of
    # `genesis_hash` under `SCP-ACTIVE-SIGNATURE-V1` (§5.16.6, §9.5).
    signed = b"SCP-CONTEXT-GENESIS-V2:" + set_digest + rest_digest
    assert sha256(signed) == genesis_hash
    signatures = b"".join(
        fixture_signature(f"vector_101.signature_{ops[op][0]}", ops[op][1], signed, CONTEXT_ACTIVE)
        for op in order
    )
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
        "signed_preimage": signed,
        "record": record,
    }


def vector_103_confirmation() -> tuple[bytes, bytes]:
    """Vector 103's `founding_digest` and the admin operator's founding
    confirmation over it (`05-contexts.md` §5.16.7, "Founding
    confirmation"), which Vector 147's founding confirmations carry."""
    ops = vector_101_operators()
    admin = identifier_bytes(CTX_ADMIN)
    admin_key = ops[admin][1]
    genesis_hash = vector_101_genesis()["genesis_hash"]
    entry_digest_2 = fixture_digest("founding entry digest 2")
    head = ops[admin][2]
    preimage = b"SCP-CONTEXT-FOUNDING-OK-V1:" + genesis_hash + admin + head + entry_digest_2
    founding_digest = sha256(preimage)
    signature = fixture_signature("vector_103.confirmation", admin_key, preimage, CONTEXT_ACTIVE)
    confirmation = admin + head + entry_digest_2 + signature
    assert len(confirmation) == 32 + 32 + 32 + SCP_SIGNATURE_BYTES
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
    emit_hex("vector_101.signed_preimage", genesis["signed_preimage"])
    for op in order:
        emit_signature_lines(f"vector_101.signature_{ops[op][0]}")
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
    emit("vector_103.founding_confirmation_len", len(confirmation))
    emit_hex("vector_103.founding_confirmation_head", confirmation[:96])
    emit_signature_lines("vector_103.confirmation")
    emit_hex("vector_103.founding_confirmation_sha256", sha256(confirmation))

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
    # The MLS leaf keys are composite keys (§9.5): the proposer's is Vector
    # 37's leaf `signature_key`, the voter's Vector 158's key. Each signs the
    # whole preimage under SCP-LEAF-SIGNATURE-V1, and `leaf_key_hash` is
    # SHA-256 of the leaf's composite `signature_key`.
    proposer_leaf_key = composite_signing_key(VECTOR_37_LEAF_SEED)
    voter_leaf_key = composite_signing_key(VECTOR_158_SEED)
    proposer_leaf_key_hash = sha256(proposer_leaf_key.public)
    governance_proposal_preimage = canonical_preimage(
        "SCP-GOVERNANCE-PROPOSAL-V1:",
        var_field(context_id),
        fixed_field(proposal_id),
        fixed_field(proposer_leaf_key_hash),
    )
    governance_proposal_digest = sha256(governance_proposal_preimage)
    emit_hex("vector_104.proposer_leaf_key_hash", proposer_leaf_key_hash)
    emit("vector_104.governance_proposal_preimage_len", len(governance_proposal_preimage))
    emit_hex("vector_104.governance_proposal_preimage", governance_proposal_preimage)
    emit_hex("vector_104.governance_proposal_canonical_hash", governance_proposal_digest)
    emit_composite_signature(
        "vector_104.governance_proposal", proposer_leaf_key, governance_proposal_preimage, CONTEXT_LEAF
    )
    leaf_key_hash = sha256(voter_leaf_key.public)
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
    emit_hex("vector_104.vote_leaf_key_hash", leaf_key_hash)
    emit("vector_104.vote_preimage_len", len(vote_preimage))
    emit_hex("vector_104.vote_preimage", vote_preimage)
    emit_hex("vector_104.vote_canonical_hash", vote_digest)
    emit_composite_signature("vector_104.vote", voter_leaf_key, vote_preimage, CONTEXT_LEAF)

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
    assert len(expired) <= 257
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
    claim_preimage = (
        b"SCP-CONTEXT-OPERATOR-CLAIM-V1:"
        + genesis_hash
        + claimant
        + claimant_head
        + u64(9)
        + fixture_digest("claim head entry digest")
        + set_digest
        + u8(len(role_name))
        + role_name
    )
    claim_digest = sha256(claim_preimage)
    emit_hex("vector_108.set_digest", set_digest)
    emit("vector_108.claim_preimage_len", len(claim_preimage))
    emit_hex("vector_108.claim_preimage", claim_preimage)
    emit_hex("vector_108.claim_digest", claim_digest)
    # The claimant's `#active` key, §25.2's tertiary composite key, signs the
    # whole preimage under SCP-ACTIVE-SIGNATURE-V1.
    emit_composite_signature(
        "vector_108.claim", composite_reference_key(3), claim_preimage, CONTEXT_ACTIVE
    )

    # --- Vector 109: an equivocation proof whose entries carry full signature sets.
    hosts = {op: ctx_host_key(ops[op][0]) for op in order}
    position = 7
    previous = fixture_digest("equivocation previous entry")
    entries = []
    for label in ("a", "b"):
        item_hash = fixture_digest(f"equivocation item {label}")
        digest = sha256(
            b"SCP-CONTEXT-CHAIN-V2:", genesis_hash, u64(position), item_hash, previous
        )
        signed = b"".join(
            record_sig(f"vector_109.entry_{label}_{ops[op][0]}", digest, op, hosts[op], ops[op][2])
            for op in order
        )
        entry = genesis_hash + u64(position) + item_hash + previous + u32(len(order)) + signed
        entries.append((digest, label, entry))
    entries.sort()
    for op in order:
        emit_hex(f"vector_109.host_key_id_{ops[op][0]}", hosts[op].key_id)
    for i, (digest, label, entry) in enumerate(entries, 1):
        emit_hex(f"vector_109.entry_digest_{i}", digest)
        emit(f"vector_109.entry_{i}_item", label)
        for op in order:
            emit_signature_lines(f"vector_109.entry_{label}_{ops[op][0]}")
        emit(f"vector_109.chain_entry_{i}_len", len(entry))
        emit_hex(f"vector_109.chain_entry_{i}_sha256", sha256(entry))
    core = b"\x01" + b"".join(u32(len(e)) + e for _, _, e in entries)
    # The assignment tail (`09-security-model.md` §9.9.3): Vector 111's two
    # host assignments, in ascending operator order, which name these host
    # keys. `evidence_hash` is over `evidence_core` alone.
    _hosts, _wraps, assignments = vector_111_assignments()
    assert all(assignments[op][1][32 + 8 : 32 + 8 + 32] == hosts[op].key_id for op in order)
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
    # Host keys and host wrapping keys from the §25.2 fixtures "host key
    # <role>" and "host wrap key <role>".
    hosts = {op: ctx_host_key(ops[op][0]) for op in order}
    wraps = {op: ctx_host_wrap_key(ops[op][0]) for op in order}
    assignments = {}
    for op in order:
        preimage = (
            b"SCP-CONTEXT-HOST-ASSIGN-V1:"
            + genesis_hash
            + op
            + u64(0)
            + hosts[op].key_id
            + wrapping_key_id(wraps[op].public)
            + ops[op][2]
        )
        signature = fixture_signature(
            f"vector_111.assignment_{ops[op][0]}", ops[op][1], preimage, CONTEXT_ACTIVE
        )
        assignment = preimage[len(b"SCP-CONTEXT-HOST-ASSIGN-V1:") + 32 :] + signature
        assert len(assignment) == HOST_ASSIGNMENT_LEN
        assignments[op] = (sha256(preimage), assignment)
    return hosts, wraps, assignments


HOST_ASSIGNMENT_LEN = 32 + 8 + 32 + 32 + 32 + 4732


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
    assignments = [take(HOST_ASSIGNMENT_LEN, f"assignment {i}") for i in range(m)]
    e = int.from_bytes(take(4, "e"), "big")
    urls = []
    for i in range(e):
        length = int.from_bytes(take(4, f"url {i} length"), "big")
        urls.append(take(length, f"url {i}").decode("utf-8"))
    k = int.from_bytes(take(4, "k"), "big")
    assert k <= 16, f"node-list frame: k = {k} exceeds MAX_OPERATORS"
    record_sigs = [take(RECORD_SIG_LEN, f"record_sig {i}") for i in range(k)]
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
    sigs = {
        op: record_sig(f"vector_49.record_sig_{ops[op][0]}", node_list_digest, op, hosts[op], ops[op][2])
        for op in order
    }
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
    assert len(record) == (
        32 + 104 + 32 + 8 + 4 + 2 * HOST_ASSIGNMENT_LEN + 4 + 33 + 34 + 4 + 2 * RECORD_SIG_LEN
    )
    frame = b"\x06" + record
    assert len(frame) == 19_648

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
    for raw, op in zip(parsed["record_sigs"], order):
        operator, host_key_id, head = raw[:32], raw[32:64], raw[64:96]
        assert (operator, host_key_id, head) == (op, hosts[op].key_id, ops[op][2])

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
        emit_hex(f"vector_49.record_sig_{ops[op][0]}.head", sigs[op][:96])
        emit_signature_lines(f"vector_49.record_sig_{ops[op][0]}")
    emit("vector_49.record_len", len(record))
    emit_hex("vector_49.frame_sha256", sha256(frame))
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
    admin_key = composite_reference_key(1)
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

    def signatures(label: str, digest: bytes) -> bytes:
        """Each operator's record signature over `digest`, in ascending
        operator order, under the fixture labels `<label>_<role>`."""
        return b"".join(
            record_sig(f"{label}_{ops[op][0]}", digest, op, hosts[op], ops[op][2]) for op in order
        )

    for op in order:
        role = ops[op][0]
        emit_hex(f"vector_111.host_key_seed_{role}", fixture_digest(f"host key {role}"))
        emit_hex(f"vector_111.host_key_id_{role}", hosts[op].key_id)
        emit_hex(f"vector_111.host_wrap_key_ikm_{role}", fixture_digest(f"host wrap key {role}"))
        emit_hex(f"vector_111.host_wrap_key_sha256_{role}", sha256(wraps[op].public))
        emit_hex(f"vector_111.host_wrap_key_id_{role}", wrapping_key_id(wraps[op].public))
        emit_hex(f"vector_111.assignment_digest_{role}", assignments[op][0])
        emit(f"vector_111.assignment_{role}_len", len(assignments[op][1]))
        emit_hex(f"vector_111.assignment_{role}_head", assignments[op][1][:136])
        emit_signature_lines(f"vector_111.assignment_{role}")

    # The genesis outlet's registration header (§5.4.1), signed under the
    # genesis term, not under genesis_hash, which commits the signature.
    outlet = genesis_outlet()
    header, v3_digest, outlet_signature = outlet["header"], outlet["digest"], outlet["signature"]
    assert outlet["set_digest"] == genesis["set_digest"]
    assert composite_verifies(admin_key.public, outlet["preimage"], CONTEXT_ACTIVE, outlet_signature)
    # Refusal: the header under genesis_hash, the term of a header a Commit
    # after genesis carries.
    under_genesis_hash = genesis_outlet_v3_digest(genesis_hash)
    assert not composite_verifies(
        admin_key.public, genesis_outlet_v3_preimage(genesis_hash), CONTEXT_ACTIVE, outlet_signature
    )
    # Refusal: the header under the term of a sibling record whose outlets
    # list alone differs, here by a second genesis outlet.
    sibling = genesis_outlet_term(
        [
            outlet_header("kat-outlet", "KAT outlet", bytes(32)),
            outlet_header("kat-outlet-sibling", "KAT outlet sibling", bytes(32)),
        ]
    )
    assert sibling["set_digest"] == outlet["set_digest"]
    assert sibling["term"] != outlet["term"]
    under_sibling = genesis_outlet_v3_digest(sibling["term"])
    assert not composite_verifies(
        admin_key.public, genesis_outlet_v3_preimage(sibling["term"]), CONTEXT_ACTIVE, outlet_signature
    )
    assert json.loads(c)["outlets"] == [header.hex()]
    emit("vector_111.context_params_len", len(c))
    emit("vector_111.context_params", c.decode())
    emit_hex("vector_111.params_hash", sha256(c))
    emit_hex("vector_111.params_hash_0", outlet["params_hash_0"])
    emit_hex("vector_111.rest_digest_0", outlet["rest_digest_0"])
    emit_hex("vector_111.genesis_outlet_term", outlet["term"])
    emit_hex("vector_111.outlet_v3_digest", v3_digest)
    emit_signature_lines("vector_111.outlet")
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
        "context_leaf_key": hosts[admin].key_id.hex(),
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
        return digest, body + u32(2) + signatures(label, digest)

    label = "vector_111.baseline"
    honest_digest, honest_frame = baseline(fields)
    emit_hex("vector_111.baseline_digest", honest_digest)
    emit("vector_111.baseline_frame_len", len(honest_frame))
    emit_hex("vector_111.baseline_frame_sha256", sha256(honest_frame))
    emit("vector_111.baseline_field_count", len(fields))
    for op in order:
        emit_signature_lines(f"vector_111.baseline_{ops[op][0]}")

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
    se += signatures("vector_113.start_entry", entry_digest_1)
    off = list(fields)
    off[3] = jcs(sorted(ceiling + ["media:voice"], key=str.encode))
    label = "vector_113.off_baseline"
    off_digest, _ = baseline(off)
    assert off_digest != honest_digest

    def hash_form(values: list[bytes], sig_label: str, digest: bytes) -> bytes:
        return (
            u64(2)
            + entry_digest_2
            + u32(len(values))
            + b"".join(sha256(v) for v in values)
            + u32(2)
            + signatures(sig_label, digest)
        )

    for label, values, sig_label, digest in (
        ("vector_113.evidence", off, "vector_113.off_baseline", off_digest),
        ("vector_113.honest", fields, "vector_111.baseline", honest_digest),
    ):
        parts = (genesis_record, c, si, se, hash_form(values, sig_label, digest), u32(0))
        evidence = b"\x04" + b"".join(u32(len(x)) + x for x in parts)
        emit(label + "_len", len(evidence))
        emit_hex(label + "_hash", sha256(b"SCP-CONTEXT-EVIDENCE-V1:", evidence))
    emit_hex("vector_113.off_baseline_digest", off_digest)
    emit_hex("vector_113.start_entry_digest_1", entry_digest_1)
    for op in order:
        emit_signature_lines(f"vector_113.start_entry_{ops[op][0]}")
        emit_signature_lines(f"vector_113.off_baseline_{ops[op][0]}")
    emit("vector_113.start_se_len", len(se))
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
    leaf_key = sha256(b"SCP test vector governance leaf key")
    assert len(leaf_key) == 32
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
    # welcome, reseat_request, rejoin_proofs and signatures, all empty.
    side = bytes(16)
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
        + signatures("vector_112.entry", entry_digest_3)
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
    # ContextExpired leaf. Any other 32-byte key fails the AEAD check.
    opened = aes_gcm_decrypt(seal_key, bytes(12), sealed[32:], genesis_hash)
    assert opened[:1] == b"\x00"
    opened = opened[1:]
    assert opened == notice
    entry_len = int.from_bytes(opened[:4], "big")
    assert opened[4 : 4 + entry_len] == entry
    rest = opened[4 + entry_len :]
    item_len = int.from_bytes(rest[:4], "big")
    read_item = rest[4 : 4 + item_len]
    read_key = rest[4 + item_len : 36 + item_len]
    read_index = int.from_bytes(rest[36 + item_len : 40 + item_len], "big")
    assert read_item[0] == 3 and read_item[1:5] == u32(16)
    read_mls = read_item[25:]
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
    for op in order:
        emit_signature_lines(f"vector_112.entry_{ops[op][0]}")
    emit("vector_112.entry_len", len(entry))
    emit_hex("vector_112.entry_sha256", sha256(entry))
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
MAX_RECORD_CHUNK_BYTES = 260_096


def join_key_seal(join_key: bytes, label: str, genesis_hash: bytes, salt: bytes, pt: bytes) -> bytes:
    """`salt ‖ AES-256-GCM(HKDF-SHA256(salt, join_key, label, 32), 0^96,
    aad = genesis_hash, pt)` (§5.16.7 "Join-time key")."""
    key = hkdf(join_key, salt, f"SCP-CONTEXT-{label}-SEAL-V1".encode(), 32)
    return salt + aes_gcm_encrypt(key, bytes(12), pt, genesis_hash)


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

    # The grant: single-shot HPKE Base to the joiner's `0xFF01` key, the
    # MLKEM1024-P384 key whose 32-byte seed is the fixture "joiner wrap key",
    # under §9.5's suite (KEM 0x0051, HKDF-SHA384, AES-256-GCM), with the 80
    # encapsulation bytes `hpke_randomness("vector_119.grant")`.
    p_add = 3
    joiner = identifier_bytes(CTX_MEMBER)
    info = b"SCP-CONTEXT-JOIN-KEY-GRANT-V1:" + genesis_hash + u64(p_add) + joiner
    assert len(info) == 102
    recipient = HybridKemKey(fixture_digest("joiner wrap key"))
    randomness = hpke_randomness("vector_119.grant")
    enc, ct = hpke_pq_seal(recipient.public, randomness, info, b"", join_key)
    assert hpke_pq_open(recipient, enc, info, b"", ct) == join_key
    grant = enc + ct
    assert len(enc) == 1665 and len(ct) == 48 and len(grant) == 1713
    emit("vector_119.p_add", p_add)
    emit_hex("vector_119.joiner", joiner)
    emit("vector_119.recipient_public_key_len", len(recipient.public))
    emit_hex("vector_119.recipient_public_key_sha256", sha256(recipient.public))
    emit_hex("vector_119.recipient_wrapping_key_id", wrapping_key_id(recipient.public))
    emit_hex("vector_119.encapsulation_randomness", randomness)
    emit_hex("vector_119.grant_info", info)
    emit("vector_119.join_key_seal_len", len(grant))
    emit_hex("vector_119.enc_sha256", sha256(enc))
    emit_hex("vector_119.ct", ct)
    emit_hex("vector_119.join_key_seal_sha256", sha256(grant))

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
    # The first blob's `A` is `tag`, `g`, `si`, `se`, `bh` (05-contexts.md
    # §5.16.7, "Records larger than one blob", the founding-evidence row):
    # `c` is in `R` only. `R` carries `tag` as its first byte, unprefixed.
    a = length_prefixed(b"\x04", genesis_record, si, se, bh)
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
    emit_hex("vector_120.genesis_record_sha256", sha256(genesis_record))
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
    assert len(founding_confirmations) == 4 + 96 + SCP_SIGNATURE_BYTES
    emit("vector_147.founding_confirmations_len", len(founding_confirmations))
    emit_hex("vector_147.founding_confirmations_sha256", sha256(founding_confirmations))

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
    commit_side = u32(len(welcome)) + welcome + u32(0) + u32(0) + u32(0)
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
    preimage = (
        b"SCP-SUBSCRIBER-SUBMIT-V1:" + genesis_hash + subscriber + key_state_head
        + sub_ad + sha256(payload)
    )
    digest = sha256(preimage)
    emit_hex("vector_116.subscriber", subscriber)
    emit_hex("vector_116.key_state_head", key_state_head)
    emit_hex("vector_116.ad", sub_ad)
    emit("vector_116.subscriber_preimage_len", len(preimage))
    emit_hex("vector_116.subscriber_preimage", preimage)
    emit_hex("vector_116.subscriber_digest", digest)
    # The subscriber's `#active` key, §25.2's tertiary composite key, signs
    # the whole preimage under SCP-ACTIVE-SIGNATURE-V1 (§9.5).
    signature = emit_composite_signature(
        "vector_116.subscriber", composite_reference_key(3), preimage, CONTEXT_ACTIVE
    )
    envelope = sub_ad + key_state_head + signature + u32(len(payload)) + payload
    assert len(envelope) == 99 + 32 + SCP_SIGNATURE_BYTES + 4 + len(payload)
    emit("vector_116.envelope_len", len(envelope))
    emit_hex("vector_116.envelope_sha256", sha256(envelope))
    submission = submission_bytes(0x02, 0, genesis_hash, subscriber, 0, 0, sub_side, envelope)
    emit_hex("vector_116.submission_hash", sha256(submission))


# The fixture wrapping key of Vector 118's bridged `NodeAddress`.
# The MLKEM1024-P384 key whose 32-byte seed is the fixture "address wrapping key".
ADDRESS_WRAP_KEY_SEED = fixture_digest("address wrapping key")
ADDRESS_SUITE = 0xF014
ADDRESS_DIRECT_URL = "wss://node.example.com/scp/v1"


def answer_sigs(label: str, record_digest: bytes) -> bytes:
    """`BE32(k) ‖ k × record_sig` by both Vector 101 operators over
    `record_digest`, each under its Vector 111 host key at the
    `key_state_head` its assignment names, in ascending operator order,
    under the fixture labels `<label>_<role>`."""
    ops = vector_101_operators()
    hosts, _wraps, _assignments = vector_111_assignments()
    order = sorted(ops)
    return u32(len(order)) + b"".join(
        record_sig(f"{label}_{ops[op][0]}", record_digest, op, hosts[op], ops[op][2])
        for op in order
    )


def emit_answer_sig_lines(label: str) -> None:
    """The signature lines of `answer_sigs(label, ...)`."""
    ops = vector_101_operators()
    for op in sorted(ops):
        emit_signature_lines(f"{label}_{ops[op][0]}")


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
    host = composite_signing_key(fixture_digest("host key admin 2"))
    wrap = fixture_wrap_key("host wrap key admin 2")
    assignment_preimage = (
        b"SCP-CONTEXT-HOST-ASSIGN-V1:"
        + genesis_hash
        + admin
        + u64(1)
        + host.key_id
        + wrapping_key_id(wrap.public)
        + admin_head
    )
    assignment_digest = sha256(assignment_preimage)
    emit_hex("vector_123.host_key_id_admin_2", host.key_id)
    emit_hex("vector_123.host_wrap_key_id_admin_2", wrapping_key_id(wrap.public))
    emit_hex("vector_123.assignment_digest", assignment_digest)
    assignment_signature = emit_composite_signature(
        "vector_123.assignment", admin_key, assignment_preimage, CONTEXT_ACTIVE
    )
    assignment = (
        admin + u64(1) + host.key_id + wrapping_key_id(wrap.public) + admin_head + assignment_signature
    )
    assert len(assignment) == HOST_ASSIGNMENT_LEN
    host_change = b"\x02" + assignment
    entry_digest_2 = fixture_digest("founding entry digest 2")
    entry_digest_3 = chain_entry_digest(genesis_hash, 3, host_change, entry_digest_2)
    emit("vector_123.host_change_item_len", len(host_change))
    emit_hex("vector_123.host_change_item_sha256", sha256(host_change))
    emit_hex("vector_123.entry_digest_3", entry_digest_3)
    entries = b""
    for op in order:
        preimage = (
            b"SCP-CONTEXT-HEAD-REATTEST-V1:" + genesis_hash + u64(3) + entry_digest_3 + op + ops[op][2]
        )
        emit_hex(f"vector_123.reattest_digest_{ops[op][0]}", sha256(preimage))
        signature = emit_composite_signature(
            f"vector_123.reattest_{ops[op][0]}", ops[op][1], preimage, CONTEXT_ACTIVE
        )
        entries += op + ops[op][2] + signature
    reattestation = u64(3) + entry_digest_3 + u32(len(order)) + entries
    assert len(reattestation) == 44 + 2 * (64 + SCP_SIGNATURE_BYTES)
    emit("vector_123.head_reattestation_len", len(reattestation))
    emit_hex("vector_123.head_reattestation_sha256", sha256(reattestation))

    # (b) A drop proof: Vector 117's first receipt names Vector 115's
    # message at position 10; the entry at position 10 orders another item.
    submissions = vector_115_submissions()
    s = submissions["message"]
    submission_hash = sha256(s)
    receipt_digest = sha256(b"SCP-CONTEXT-RECEIPT-V2:", genesis_hash, u64(10), submission_hash)
    r = u64(10) + submission_hash + answer_sigs("vector_117.message_receipt", receipt_digest)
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
        + b"".join(
            record_sig(f"vector_123.drop_entry_{ops[op][0]}", digest, op, hosts[op], ops[op][2])
            for op in order
        )
    )
    core = b"\x02" + u32(len(r)) + r + u32(len(e)) + e + u32(len(s)) + s
    evidence = core + u32(len(order)) + b"".join(assignments[op][1] for op in order)
    emit_hex("vector_123.drop_entry_digest", digest)
    for op in order:
        emit_signature_lines(f"vector_123.drop_entry_{ops[op][0]}")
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
    fields = issuer + issuer_head + genesis_hash + operator + evidence_hash + u64(issued_at)
    preimage = b"SCP-CONTEXT-MISCONDUCT-V1:" + fields
    digest = sha256(preimage)
    emit("vector_140.issued_at", issued_at)
    emit("vector_140.preimage_len", len(preimage))
    emit_hex("vector_140.preimage", preimage)
    emit_hex("vector_140.misconduct_digest", digest)
    # The issuer's `#active` key signs the whole preimage (§7.4.2, §9.5).
    signature = emit_composite_signature("vector_140.attestation", issuer_key, preimage, CONTEXT_ACTIVE)
    attestation = fields + signature
    assert len(attestation) == 168 + SCP_SIGNATURE_BYTES
    emit("vector_140.attestation_len", len(attestation))
    emit_hex("vector_140.attestation_sha256", sha256(attestation))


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
        body = u64(position) + submission_hash + answer_sigs(f"vector_117.{label}", digest)
        assert len(body) == 8 + 32 + 4 + 2 * RECORD_SIG_LEN
        emit_hex(f"vector_117.{label}.receipt_digest", digest)
        emit_answer_sig_lines(f"vector_117.{label}")
        emit(f"vector_117.{label}.body_len", len(body))
        emit_hex(f"vector_117.{label}.body_sha256", sha256(body))

    def refusal(label: str, submission_hash: bytes, reason: int, detail: bytes) -> None:
        tail = (
            submission_hash + u64(head_position) + head_entry_digest
            + reason.to_bytes(2, "big") + u32(len(detail)) + detail
        )
        digest = sha256(b"SCP-CONTEXT-REFUSAL-V2:", genesis_hash, tail)
        body = tail + answer_sigs(f"vector_117.{label}", digest)
        emit_hex(f"vector_117.{label}.refusal_digest", digest)
        emit_answer_sig_lines(f"vector_117.{label}")
        emit(f"vector_117.{label}.body_len", len(body))
        emit_hex(f"vector_117.{label}.body_sha256", sha256(body))

    receipt("message_receipt", 10, message_hash)
    refusal("message_refusal_11", message_hash, 11, b"")
    refusal("message_refusal_8", message_hash, 8, u64(2))
    # A resubmission's receipt names its inner submission_hash, a refusal of
    # it the resubmission's own.
    receipt("resubmission_receipt", 11, message_hash)
    refusal("resubmission_refusal", resubmission_hash, 11, b"")

    # --- Vector 118: address records at sequence 1 under Vector 111's assignments.
    hosts, wraps, assignments = vector_111_assignments()
    # `host_wrap_key` is the leaf operator's, the admin's (§5.16.5).
    host_wrap_key = wraps[identifier_bytes(CTX_ADMIN)].public
    absent = sha256(b"\x00")
    url = ADDRESS_DIRECT_URL.encode()
    direct = u32(len(url)) + url + u32(32) + absent
    bridge_url = PUSH_BRIDGE_URL.encode()
    target = push_vector_bridge_target(INCEPTION_IDENTIFIER)
    wrapping_key = HybridKemKey(ADDRESS_WRAP_KEY_SEED).public
    bridged = (
        u32(len(bridge_url)) + bridge_url + u32(32 + len(wrapping_key)) + target + wrapping_key
    )
    emit_hex("vector_118.bridge_target", target)
    emit_hex("vector_118.wrapping_key_seed", ADDRESS_WRAP_KEY_SEED)
    emit("vector_118.wrapping_key_len", len(wrapping_key))
    emit_hex("vector_118.wrapping_key_sha256", sha256(wrapping_key))
    emit("vector_118.suite", f"0x{ADDRESS_SUITE:04X}")
    sequence = 1
    for label, route in (("direct", direct), ("bridged", bridged)):
        digest = sha256(
            b"SCP-CONTEXT-ADDRESS-V5:",
            genesis_hash,
            u64(sequence),
            u16(ADDRESS_SUITE),
            u32(len(order)),
            b"".join(assignments[op][0] for op in order),
            host_wrap_key,
            u32(len(route)),
            route,
        )
        record = (
            genesis_hash
            + u64(sequence)
            + u16(ADDRESS_SUITE)
            + u32(len(order))
            + b"".join(assignments[op][1] for op in order)
            + host_wrap_key
            + u32(len(route))
            + route
            + answer_sigs(f"vector_118.{label}", digest)
        )
        assert len(record) == (
            32 + 8 + 2 + 4 + 2 * HOST_ASSIGNMENT_LEN + 1665 + 4 + len(route) + 4 + 2 * RECORD_SIG_LEN
        )
        if label == "direct":
            emit_hex(f"vector_118.{label}.route_field", route)
        else:
            emit(f"vector_118.{label}.route_field_len", len(route))
            emit_hex(f"vector_118.{label}.route_field_head", route[: len(route) - len(wrapping_key)])
            emit_hex(f"vector_118.{label}.route_field_sha256", sha256(route))
        emit_hex(f"vector_118.{label}.address_digest", digest)
        emit_answer_sig_lines(f"vector_118.{label}")
        emit(f"vector_118.{label}.record_len", len(record))
        emit_hex(f"vector_118.{label}.record_sha256", sha256(record))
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
    # Each artifact carries a next-set key's 32-byte seed (§9.5 "Keys from
    # seeds"), here §25.2's tertiary scalar's bytes read as a seed, and the
    # commitment is the pre-rotation commitment of the SLH-DSA-SHA2-192s key
    # that seed derives (§9.7.4.2 definitions).
    scalar = REF_KEY_3.private_bytes
    public = recovery_public_from_seed(scalar)
    commitment = sha256(PREROTATION_SEPARATOR + public)
    emit_hex("vector_142.seed", scalar)
    emit_hex("vector_142.public_key", public)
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
    assert len(entry) == 104 + 4 + 2 * RECORD_SIG_LEN
    # The entry names position 3 and hashes to the digest the head names.
    assert entry[32:40] == u64(3)
    assert sha256(b"SCP-CONTEXT-CHAIN-V2:", entry[:104]) == entry_digest_3
    member = identifier_bytes(CTX_MEMBER)
    role, member_key, key_state_head, _ = vector_101_operators()[member]
    assert role == "member" and key_state_head == fixture_digest("member genesis head")
    position, last_sent_sequence, leaf_index = 3, 7, 1
    head_preimage = (
        b"SCP-CONTEXT-HEAD-V1:"
        + genesis_hash
        + u64(position)
        + entry_digest_3
        + u64(last_sent_sequence)
        + member
        + u32(leaf_index)
        + key_state_head
    )
    head_digest = sha256(head_preimage)
    # The member's `#active` key signs the whole preimage (§9.5).
    signature = fixture_signature("vector_121.head", member_key, head_preimage, CONTEXT_ACTIVE)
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
    assert len(record) == 116 + SCP_SIGNATURE_BYTES + 4 + len(entry)
    head_salt = fixture_digest("head record seal salt")
    head_sealed = join_key_seal(join_key, "HEAD", genesis_hash, head_salt, b"\x00" + record)
    assert len(head_sealed) == 32 + 1 + len(record) + 16
    divergence = u32(len(entry)) + entry
    divergence_salt = fixture_digest("divergence post seal salt")
    divergence_sealed = join_key_seal(
        join_key, "DIVERGENCE", genesis_hash, divergence_salt, b"\x00" + divergence
    )
    emit("vector_121.head_preimage_len", len(head_preimage))
    emit_hex("vector_121.head_preimage", head_preimage)
    emit_hex("vector_121.head_digest", head_digest)
    emit_signature_lines("vector_121.head")
    emit("vector_121.head_record_len", len(record))
    emit_hex("vector_121.head_record_head", record[:116])
    emit_hex("vector_121.head_record_sha256", sha256(record))
    emit("vector_121.head_sealed_len", len(head_sealed))
    emit_hex("vector_121.head_sealed_sha256", sha256(head_sealed))
    emit("vector_121.divergence_len", len(divergence))
    emit("vector_121.divergence_sealed_len", len(divergence_sealed))
    emit_hex("vector_121.divergence_sealed_sha256", sha256(divergence_sealed))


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
    emit_hex("vector_122.start_item_sha256", sha256(si))
    emit_hex("vector_122.start_item_hash", context_item_hash(si))
    host_change = b"\x02" + member
    assert len(host_change) == 1 + HOST_ASSIGNMENT_LEN
    emit("vector_122.host_change_item_len", len(host_change))
    emit_hex("vector_122.host_change_item_sha256", sha256(host_change))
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
    emit_hex("vector_122.baseline_frame_sha256", sha256(frame))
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
    composite_sign_and_emit(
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
    composite_sign_and_emit(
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
    composite_sign_and_emit(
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
    composite_sign_and_emit("vector_151", head + fixed_field(VECTOR_151_DROP_EVENT))
    section("§25.42 Vector 152 BroadcastEpochAdvance without a drop event")
    composite_sign_and_emit("vector_152", head + absent_fixed())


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
        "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"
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
    "exporter_secret": (
        "5b92680d4c918985d6184e85b2696079047c2ecc21c19f58ed7bbbbed68a2037"
        "20120ce34ae2dc8aac2e992b484f3738"
    ),
    "exports[0].exporter_context": (
        "70736575646f72616e646f6d30"
    ),
    "exports[0].exported_value": (
        "29c8d4342d91ac6b7be5167cd58db0d6f0db21356c4dda73964e0d1bcca575fb"
    ),
    "exports[1].exporter_context": (
        "70736575646f72616e646f6d31"
    ),
    "exports[1].exported_value": (
        "8218e9f4d94056911a6e0b46446ea36b02f16ed7b8f2d7333a153dd7d914c422"
    ),
    "exports[2].exporter_context": (
        "70736575646f72616e646f6d32"
    ),
    "exports[2].exported_value": (
        "9470d784dddfa4c994942dbbc6466d7bf557253f1055018a7c0e7c11d1f91b19"
    ),
    "exports[3].exporter_context": (
        "70736575646f72616e646f6d33"
    ),
    "exports[3].exported_value": (
        "d3e89c0a3ae9836c5de623e4470de1cafab694f2fa17ebb144aa2f93d9ad7491"
    ),
    "exports[4].exporter_context": (
        "70736575646f72616e646f6d34"
    ),
    "exports[4].exported_value": (
        "1909e2bc8d6d98ca41f88f000c0cb0722160a4263cee5e1bd5817f276248db54"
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
    # The exporter (RFC 9180 §5.3): exporter_secret = LabeledExpand(secret,
    # "exp", ks_context, Nh), and each export LabeledExpand(exporter_secret,
    # "sec", exporter_context, L), every L 32 here.
    exporter_secret = labeled_expand(secret, b"exp", ks_context, 48)
    assert exporter_secret == hpke["exporter_secret"], "exporter_secret differs"
    emit_hex("vector_154.exporter_secret", exporter_secret)
    for i in range(5):
        context = hpke[f"exports[{i}].exporter_context"]
        value = labeled_expand(exporter_secret, b"sec", context, 32)
        assert value == hpke[f"exports[{i}].exported_value"], f"export {i} differs"
        emit_hex(f"vector_154.export_{i}.exporter_context", context)
        emit_hex(f"vector_154.export_{i}.exported_value", value)

    section("§25.43 Vector 155 wrapping_key_id")
    preimage = b"SCP-WRAPPING-KEY-ID-V1:" + (0x0051).to_bytes(2, "big") + pk_rm
    assert len(preimage) == 1690
    emit_hex("vector_155.preimage_head", preimage[:25])
    emit("vector_155.preimage_len", str(len(preimage)))
    emit_hex("vector_155.wrapping_key_id", hashlib.sha256(preimage).digest())


# ---------------------------------------------------------------------------
# FIPS 205 SLH-DSA-SHA2-192s, FIPS 204 ML-DSA-87 key generation and P-384 point
# multiplication, for the recovery-key, seed and key_id vectors of §25.44
# (`09-security-model.md` §9.5). Each is written against its standard and
# checked against a published vector before it prints a value: SLH-DSA against
# NIST's ACVP keyGen and sigVer cases (Vector 157), ML-DSA-87 and P-384 against
# RFC 10073's composite key (Vector 153).
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------- P-384
P384_P = 2**384 - 2**128 - 2**96 + 2**32 - 1
P384_B = int(
    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
    "c656398d8a2ed19d2a85c8edd3ec2aef",
    16,
)
P384_GX = int(
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
    "5502f25dbf55296c3a545e3872760ab7",
    16,
)
P384_GY = int(
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0"
    "0a60b1ce1d7e819d7a431d7c90ea0e5f",
    16,
)


def p384_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P384_P == 0:
            return None
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P384_P) % P384_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P384_P) % P384_P
    x3 = (lam * lam - x1 - x2) % P384_P
    return x3, (lam * (x1 - x3) - y1) % P384_P


def p384_public(k):
    result, addend = None, (P384_GX, P384_GY)
    while k:
        if k & 1:
            result = p384_add(result, addend)
        addend = p384_add(addend, addend)
        k >>= 1
    x, y = result
    assert (y * y - (x * x * x - 3 * x + P384_B)) % P384_P == 0
    return b"\x04" + x.to_bytes(48, "big") + y.to_bytes(48, "big")


# ---------------------------------------------------------------- ML-DSA-87 KeyGen_internal (FIPS 204)
MLDSA_Q = 8380417
MLDSA_ZETA = 1753
MLDSA_K, MLDSA_L, MLDSA_ETA, MLDSA_D = 8, 7, 2, 13


def _bitrev8(m):
    return int(f"{m:08b}"[::-1], 2)


MLDSA_ZETAS = [pow(MLDSA_ZETA, _bitrev8(i), MLDSA_Q) for i in range(256)]


def mldsa_ntt(w):
    a = list(w)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = MLDSA_ZETAS[m]
            for j in range(start, start + length):
                t = z * a[j + length] % MLDSA_Q
                a[j + length] = (a[j] - t) % MLDSA_Q
                a[j] = (a[j] + t) % MLDSA_Q
            start += 2 * length
        length //= 2
    return a


def mldsa_ntt_inv(a_hat):
    w = list(a_hat)
    m, length = 256, 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = -MLDSA_ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % MLDSA_Q
                w[j + length] = (t - w[j + length]) % MLDSA_Q
                w[j + length] = z * w[j + length] % MLDSA_Q
            start += 2 * length
        length *= 2
    f = 8347681  # 256^-1 mod q
    return [f * x % MLDSA_Q for x in w]


def mldsa_rej_ntt_poly(seed):
    for size in (840, 2048, 8192):
        stream = hashlib.shake_128(seed).digest(size)
        out, at = [], 0
        while len(out) < 256 and at + 3 <= len(stream):
            b0, b1, b2 = stream[at], stream[at + 1], stream[at + 2] & 0x7F
            at += 3
            z = (b2 << 16) | (b1 << 8) | b0
            if z < MLDSA_Q:
                out.append(z)
        if len(out) == 256:
            return out
    raise AssertionError("RejNTTPoly ran out of stream")


def mldsa_rej_bounded_poly(seed):
    for size in (512, 2048, 8192):
        stream = hashlib.shake_256(seed).digest(size)
        out = []
        for byte in stream:
            for z in (byte & 0x0F, byte >> 4):
                if len(out) < 256 and z < 15:
                    out.append((2 - (z % 5)) % MLDSA_Q)
            if len(out) == 256:
                return out
    raise AssertionError("RejBoundedPoly ran out of stream")


def mldsa87_public_key(xi):
    """FIPS 204 ML-DSA.KeyGen_internal(ξ) for ML-DSA-87, returning pk."""
    expanded = hashlib.shake_256(xi + bytes([MLDSA_K, MLDSA_L])).digest(128)
    rho, rho_prime = expanded[:32], expanded[32:96]
    a_hat = [
        [mldsa_rej_ntt_poly(rho + bytes([s, r])) for s in range(MLDSA_L)]
        for r in range(MLDSA_K)
    ]
    s1 = [mldsa_rej_bounded_poly(rho_prime + r.to_bytes(2, "little")) for r in range(MLDSA_L)]
    s2 = [
        mldsa_rej_bounded_poly(rho_prime + (r + MLDSA_L).to_bytes(2, "little"))
        for r in range(MLDSA_K)
    ]
    s1_hat = [mldsa_ntt(p) for p in s1]
    packed = bytearray(rho)
    for r in range(MLDSA_K):
        acc = [0] * 256
        for s in range(MLDSA_L):
            for i in range(256):
                acc[i] = (acc[i] + a_hat[r][s][i] * s1_hat[s][i]) % MLDSA_Q
        t = [(x + y) % MLDSA_Q for x, y in zip(mldsa_ntt_inv(acc), s2[r])]
        t1 = []
        for x in t:
            r0 = x % (1 << MLDSA_D)
            if r0 > (1 << (MLDSA_D - 1)):
                r0 -= 1 << MLDSA_D
            t1.append((x - r0) >> MLDSA_D)
        bits = 0
        for i, c in enumerate(t1):
            bits |= c << (10 * i)
        packed += bits.to_bytes(320, "little")
    assert len(packed) == 2592
    return bytes(packed)


# ---------------------------------------------------------------- SLH-DSA-SHA2-192s (FIPS 205)
SLH_N, SLH_H, SLH_D, SLH_HP, SLH_A, SLH_K, SLH_LGW, SLH_M = 24, 63, 7, 9, 14, 17, 4, 39
SLH_W = 16
SLH_LINKS = [link.to_bytes(4, "big") for link in range(SLH_W)]
SLH_LEN1 = 2 * SLH_N
SLH_LEN2 = 3
SLH_LEN = SLH_LEN1 + SLH_LEN2
SLH_SIG_LEN = (1 + SLH_K * (1 + SLH_A) + SLH_H + SLH_D * SLH_LEN) * SLH_N
assert SLH_SIG_LEN == 16224
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class Adrs:
    def __init__(self):
        self.b = bytearray(32)

    def copy(self):
        other = Adrs()
        other.b = bytearray(self.b)
        return other

    def _set(self, at, width, value):
        self.b[at : at + width] = value.to_bytes(width, "big")

    def layer(self, v):
        self._set(0, 4, v)

    def tree(self, v):
        self._set(4, 12, v)

    def type_and_clear(self, v):
        self._set(16, 4, v)
        self.b[20:32] = bytes(12)

    def keypair(self, v):
        self._set(20, 4, v)

    def get_keypair(self):
        return int.from_bytes(self.b[20:24], "big")

    def chain(self, v):
        self._set(24, 4, v)

    def tree_height(self, v):
        self._set(24, 4, v)

    def hash(self, v):
        self._set(28, 4, v)

    def tree_index(self, v):
        self._set(28, 4, v)

    def get_tree_index(self):
        return int.from_bytes(self.b[28:32], "big")

    def compressed(self):
        return bytes(self.b[3:4] + self.b[8:16] + self.b[19:20] + self.b[20:32])


def slh_f(pk_seed, adrs, m):
    return hashlib.sha256(pk_seed + bytes(64 - SLH_N) + adrs.compressed() + m).digest()[:SLH_N]


slh_prf = slh_f


def slh_h(pk_seed, adrs, m):
    return hashlib.sha512(pk_seed + bytes(128 - SLH_N) + adrs.compressed() + m).digest()[:SLH_N]


slh_t = slh_h


def slh_h_msg(r, pk_seed, pk_root, m):
    inner = hashlib.sha512(r + pk_seed + pk_root + m).digest()
    seed, out, counter = r + pk_seed + inner, b"", 0
    while len(out) < SLH_M:
        out += hashlib.sha512(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:SLH_M]


def base_2b(x, b, out_len):
    at, bits, total, out = 0, 0, 0, []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[at]
            at += 1
            bits += 8
        bits -= b
        out.append((total >> bits) % (1 << b))
    return out


def slh_chain(x, i, s, pk_seed, adrs):
    # slh_f written out: the chains call it four million times. Every link hashes the same
    # first block, and the compressed address differs only in its last four bytes, the link.
    if s == 0:
        return x
    adrs.hash(i + s - 1)
    first_block = hashlib.sha256(pk_seed + bytes(64 - SLH_N))
    address = adrs.compressed()[:-4]
    for j in range(i, i + s):
        link = first_block.copy()
        link.update(address + SLH_LINKS[j] + x)
        x = link.digest()[:SLH_N]
    return x


def wots_pkgen(sk_seed, pk_seed, adrs):
    sk_adrs = adrs.copy()
    sk_adrs.type_and_clear(WOTS_PRF)
    sk_adrs.keypair(adrs.get_keypair())
    tmp = b""
    for i in range(SLH_LEN):
        sk_adrs.chain(i)
        sk = slh_prf(pk_seed, sk_adrs, sk_seed)
        adrs.chain(i)
        tmp += slh_chain(sk, 0, SLH_W - 1, pk_seed, adrs)
    pk_adrs = adrs.copy()
    pk_adrs.type_and_clear(WOTS_PK)
    pk_adrs.keypair(adrs.get_keypair())
    return slh_t(pk_seed, pk_adrs, tmp)


def xmss_node(sk_seed, i, z, pk_seed, adrs):
    if z == 0:
        adrs.type_and_clear(WOTS_HASH)
        adrs.keypair(i)
        return wots_pkgen(sk_seed, pk_seed, adrs)
    left = xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    right = xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.type_and_clear(TREE)
    adrs.tree_height(z)
    adrs.tree_index(i)
    return slh_h(pk_seed, adrs, left + right)


def slh_keygen_internal(sk_seed, sk_prf, pk_seed):
    adrs = Adrs()
    adrs.layer(SLH_D - 1)
    return pk_seed + xmss_node(sk_seed, 0, SLH_HP, pk_seed, adrs)


def wots_pk_from_sig(sig, m, pk_seed, adrs):
    msg = base_2b(m, SLH_LGW, SLH_LEN1)
    csum = sum(SLH_W - 1 - v for v in msg) << 4
    msg += base_2b(csum.to_bytes(2, "big"), SLH_LGW, SLH_LEN2)
    tmp = b""
    for i in range(SLH_LEN):
        adrs.chain(i)
        tmp += slh_chain(sig[i * SLH_N : (i + 1) * SLH_N], msg[i], SLH_W - 1 - msg[i], pk_seed, adrs)
    pk_adrs = adrs.copy()
    pk_adrs.type_and_clear(WOTS_PK)
    pk_adrs.keypair(adrs.get_keypair())
    return slh_t(pk_seed, pk_adrs, tmp)


def _climb(node, idx, auth, pk_seed, adrs, height):
    for k in range(height):
        adrs.tree_height(k + 1)
        sibling = auth[k * SLH_N : (k + 1) * SLH_N]
        if (idx >> k) % 2 == 0:
            adrs.tree_index(adrs.get_tree_index() // 2)
            node = slh_h(pk_seed, adrs, node + sibling)
        else:
            adrs.tree_index((adrs.get_tree_index() - 1) // 2)
            node = slh_h(pk_seed, adrs, sibling + node)
    return node


def xmss_pk_from_sig(idx, sig_xmss, m, pk_seed, adrs):
    adrs.type_and_clear(WOTS_HASH)
    adrs.keypair(idx)
    node = wots_pk_from_sig(sig_xmss[: SLH_LEN * SLH_N], m, pk_seed, adrs)
    adrs.type_and_clear(TREE)
    adrs.tree_index(idx)
    return _climb(node, idx, sig_xmss[SLH_LEN * SLH_N :], pk_seed, adrs, SLH_HP)


def fors_pk_from_sig(sig_fors, md, pk_seed, adrs):
    indices = base_2b(md, SLH_A, SLH_K)
    roots = b""
    for i in range(SLH_K):
        at = i * (SLH_A + 1) * SLH_N
        sk = sig_fors[at : at + SLH_N]
        adrs.tree_height(0)
        adrs.tree_index(i * (1 << SLH_A) + indices[i])
        node = slh_f(pk_seed, adrs, sk)
        auth = sig_fors[at + SLH_N : at + (SLH_A + 1) * SLH_N]
        roots += _climb(node, indices[i], auth, pk_seed, adrs, SLH_A)
    pk_adrs = adrs.copy()
    pk_adrs.type_and_clear(FORS_ROOTS)
    pk_adrs.keypair(adrs.get_keypair())
    return slh_t(pk_seed, pk_adrs, roots)


def slh_verify(pk, message, context, sig):
    """FIPS 205 slh_verify, pure form, with a context string."""
    if len(sig) != SLH_SIG_LEN or len(pk) != 2 * SLH_N or len(context) > 255:
        return False
    m_prime = b"\x00" + bytes([len(context)]) + context + message
    pk_seed, pk_root = pk[:SLH_N], pk[SLH_N:]
    r = sig[:SLH_N]
    fors_end = (1 + SLH_K * (1 + SLH_A)) * SLH_N
    sig_fors, sig_ht = sig[SLH_N:fors_end], sig[fors_end:]
    digest = slh_h_msg(r, pk_seed, pk_root, m_prime)
    md = digest[:30]
    idx_tree = int.from_bytes(digest[30:37], "big") % (1 << (SLH_H - SLH_HP))
    idx_leaf = int.from_bytes(digest[37:39], "big") % (1 << SLH_HP)
    adrs = Adrs()
    adrs.tree(idx_tree)
    adrs.type_and_clear(FORS_TREE)
    adrs.keypair(idx_leaf)
    node = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    layer_len = (SLH_HP + SLH_LEN) * SLH_N
    adrs = Adrs()
    adrs.tree(idx_tree)
    node = xmss_pk_from_sig(idx_leaf, sig_ht[:layer_len], node, pk_seed, adrs)
    for j in range(1, SLH_D):
        idx_leaf = idx_tree % (1 << SLH_HP)
        idx_tree >>= SLH_HP
        adrs.layer(j)
        adrs.tree(idx_tree)
        node = xmss_pk_from_sig(
            idx_leaf, sig_ht[j * layer_len : (j + 1) * layer_len], node, pk_seed, adrs
        )
    return node == pk_root


def wots_sign(m, sk_seed, pk_seed, adrs):
    msg = base_2b(m, SLH_LGW, SLH_LEN1)
    csum = sum(SLH_W - 1 - v for v in msg) << 4
    msg += base_2b(csum.to_bytes(2, "big"), SLH_LGW, SLH_LEN2)
    sk_adrs = adrs.copy(); sk_adrs.type_and_clear(WOTS_PRF); sk_adrs.keypair(adrs.get_keypair())
    sig = b""
    for i in range(SLH_LEN):
        sk_adrs.chain(i); sk = slh_prf(pk_seed, sk_adrs, sk_seed)
        adrs.chain(i); sig += slh_chain(sk, 0, msg[i], pk_seed, adrs)
    return sig

def xmss_sign(m, sk_seed, idx, pk_seed, adrs):
    auth = b""
    for j in range(SLH_HP):
        k = (idx >> j) ^ 1
        auth += xmss_node(sk_seed, k, j, pk_seed, adrs)
    adrs.type_and_clear(WOTS_HASH); adrs.keypair(idx)
    return wots_sign(m, sk_seed, pk_seed, adrs) + auth

def ht_sign(m, sk_seed, pk_seed, idx_tree, idx_leaf):
    adrs = Adrs(); adrs.tree(idx_tree)
    sig = xmss_sign(m, sk_seed, idx_leaf, pk_seed, adrs)
    root = xmss_pk_from_sig(idx_leaf, sig, m, pk_seed, adrs)
    out = sig
    for j in range(1, SLH_D):
        idx_leaf = idx_tree % (1 << SLH_HP); idx_tree >>= SLH_HP
        adrs.layer(j); adrs.tree(idx_tree)
        sig = xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
        out += sig
        if j < SLH_D - 1:
            root = xmss_pk_from_sig(idx_leaf, sig, root, pk_seed, adrs)
    return out

def fors_node(sk_seed, i, z, pk_seed, adrs):
    if z == 0:
        sk_adrs = adrs.copy(); sk_adrs.type_and_clear(FORS_PRF); sk_adrs.keypair(adrs.get_keypair()); sk_adrs.tree_index(i)
        sk = slh_prf(pk_seed, sk_adrs, sk_seed)
        adrs.tree_height(0); adrs.tree_index(i)
        return slh_f(pk_seed, adrs, sk)
    l = fors_node(sk_seed, 2*i, z-1, pk_seed, adrs); r = fors_node(sk_seed, 2*i+1, z-1, pk_seed, adrs)
    adrs.tree_height(z); adrs.tree_index(i)
    return slh_h(pk_seed, adrs, l + r)

def fors_sign(md, sk_seed, pk_seed, adrs):
    indices = base_2b(md, SLH_A, SLH_K); sig = b""
    for i in range(SLH_K):
        sk_adrs = adrs.copy(); sk_adrs.type_and_clear(FORS_PRF); sk_adrs.keypair(adrs.get_keypair()); sk_adrs.tree_index(i*(1<<SLH_A)+indices[i])
        sig += slh_prf(pk_seed, sk_adrs, sk_seed)
        for j in range(SLH_A):
            s = (indices[i] >> j) ^ 1
            sig += fors_node(sk_seed, i*(1 << (SLH_A-j)) + s, j, pk_seed, adrs)
    return sig

def slh_sign(sk, message, context, addrnd):
    """FIPS 205 slh_sign, pure form, hedged with `addrnd`, with a context string."""
    sk_seed, sk_prf, pk_seed, pk_root = sk[:24], sk[24:48], sk[48:72], sk[72:]
    mp = b"\x00" + bytes([len(context)]) + context + message
    r = hmac.new(sk_prf, addrnd + mp, hashlib.sha512).digest()[:SLH_N]
    digest = slh_h_msg(r, pk_seed, pk_root, mp)
    md = digest[:30]
    idx_tree = int.from_bytes(digest[30:37], "big") % (1 << 54)
    idx_leaf = int.from_bytes(digest[37:39], "big") % (1 << 9)
    adrs = Adrs(); adrs.tree(idx_tree); adrs.type_and_clear(FORS_TREE); adrs.keypair(idx_leaf)
    sf = fors_sign(md, sk_seed, pk_seed, adrs)
    pk_fors = fors_pk_from_sig(sf, md, pk_seed, adrs)
    return r + sf + ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)


# Vector 157's published fields, NIST ACVP-Server commit 3adf083,
# gen-val/json-files: SLH-DSA-sigVer-FIPS205/internalProjection.json (SHA-256
# VECTOR_157_SIG_VER_SOURCE_SHA256) test group 21 (SLH-DSA-SHA2-192s, external
# interface, pure), tcId 288; and SLH-DSA-keyGen-FIPS205/internalProjection.json
# (SHA-256 VECTOR_157_KEY_GEN_SOURCE_SHA256) test group 5, tcId 41. Each value is
# the JSON field's hex as published, lowercased; `emit_recovery_and_seed_vectors`
# pins each by its SHA-256 before it uses it.
VECTOR_157_SIG_VER_SOURCE_SHA256 = (
    "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0"
)
VECTOR_157_KEY_GEN_SOURCE_SHA256 = (
    "37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592"
)
VECTOR_157_SIG_VER_PUBLISHED = {
    "pk": (
        "72c4b04645524868a874c3110cc307404b6f5370543985aad91ca74d56b75009"
        "4f5f7c535eaae981a9835947fad02167"
    ),
    "sk": (
        "6a457e0e3e954b41c7404b89e5f4906d06f6c66f8b7285c92a2f30b0a2a2fef8"
        "f67ece0390054492ac27c59132b562c872c4b04645524868a874c3110cc30740"
        "4b6f5370543985aad91ca74d56b750094f5f7c535eaae981a9835947fad02167"
    ),
    "additionalRandomness": "de9170fa358fd9fd162a5ff799577ac95ba4df22f85e98df",
    "message": "cd",
    "context": (
        "aeb14975306b4dc54b8da748ba5268e08510ba5b66c9608c70140c951b683c85"
        "d92b4d9e6f5f0ed086c6c0fae3eadd6839fa8a34e4710bfb4fb9d43e3cd38c0c"
        "878b3398baa2db0f459f"
    ),
    "signature": (
        "06ebadf0816689ed0449909802d3d3cf6b08129ec290d135df61332f166cfdf9"
        "006af9d28eb2f618522113d45eab0a09f8f80a7d0fd53207c149f2f7a18fb488"
        "89e3b1707f5f7add66ba58db88f6ae519121c847f30de29fab370e58fd227aac"
        "d8c3e226a08d736b041e7a5241d9ea092e01cc909fde30347d8f929019592982"
        "db2a7e303129b3711a9163cdefadb1c7150f1ed95a263fd7703fb1da93ebaa83"
        "d007b364e9e396bead11f00602fc695d2056bfe85aca9d2888a42bedb00a5cd2"
        "c4e87191cb821d6a5154704971fbd07bd128eee43eef53747e0e9a863c2ac963"
        "50018f03ed0ce56d9e4ac5e035fe6167b29208a589690b760a1256db94f9e8c9"
        "ba59a36728e05900739c29adb1ab53b4c6293119b773028d53fa3cd39e2df1a1"
        "dc2a33de883d072d879c8d61d07d7bbe2d5241cb358911f32bce67021e24f044"
        "4d6a096050c0c7624e04d3c4dc78a1180cbfca65bf3b63e6bea756a3a567fe4a"
        "725dc1a3a44672a385edd1eaeac89e302ae3783e24534a7c04efb69ba5fdc88d"
        "53a5ab0976b11fa965d001b49b11659d8939274ded31baa7e2610a9a1d73e734"
        "8c24ff43f871338dc8bb9f6703f5ca4de5541dea6321ffefcd570e48a23fd527"
        "27466625f9b8388746926f57dbc6d9f3afa391790821aacb6360df087dd3b8d4"
        "e06cc51a05bb449ac1b8a7ef70f6adfd904d7f9316274e23590cbf1f6e192a13"
        "f82b3e75f5fc507264c5be86d715d4938c6f4951ba477bbf40ad0385f787120c"
        "90215fc762bade48990fad837709345a38d8c397d52773eded323a08b4110925"
        "a6ebcf0c91f14ef5695ac56b4731dfc186db13eabb46d2e2ca8cedd7c517f0b6"
        "243bc6091476fc1c03a9d33d8778c854a130dc542a87c41560f33bde53b5a1f0"
        "bdc60460254f557180ea54aea1a3f94a16b777ab4fb26f64afe10482af4c4509"
        "0ea7a661fd672f8f396023ad4a860812c57828c4d6f4fc36d900108e28be7650"
        "964cb1099b4165d8b8fd478392ca36e225c00afe6a8f960ea218d46d46ff3112"
        "9605516744e5410526da2851b826ce066ae2dd0ae1ea07fa0228c8f497fdd973"
        "7da0527cab50522e7d8a9e957f24870869bd463136f54358c2ffa02d5768be8a"
        "02683c916a89a9feb25ab926caad8d663351e4aa5649fd811bb583f9104adf68"
        "f3d8f14f68b0472a1c6231d0d4ffbe34dfa6c18ff0d93ec406569b5998dace82"
        "e7e55f483b24c9f7370eee97c5b94f275ad8665f9db20a6911c4ff8c732f93ba"
        "3292340510d8af1925185f2a396f083d0e0ceebe647d3c70afdc95ef10ed982f"
        "94a736185f8d66f415bc2e9b836070b17c42c646ec36b740cdc890a43e131423"
        "791f02803a9ea17d87bb785fb3ac25bb3470d1f12bdf6d18a340add80e110fda"
        "f604b09bc9dce9399e8bf19165837d01b53f7ce32644bb14312b5fadff9d2458"
        "aa69c0b8dde3c9eaefeb2622252eb65570816cdd2bc77208a242101ac8fd3a0e"
        "986d56d8eb6158f050cddb1b4f1cbf20a9cd59086406f84150025887a63208da"
        "7da711563316cf3137d91771284dc7c2a968ed208663d30e17173d5d3387b105"
        "cf596a05d910e5fca05541d3b6427902ae88bf59e0f654481308856a9ccd2087"
        "18a9f9ac5a31d7b3c4bf23eb4179491f6148cf453605df4e13673e867ab7101a"
        "86ec6b493c79178d85fbdbac5230b3f0b51cadf92b6516f95d6cf06a9db0e885"
        "a6866a8796e291d32968aa111cf2fc2f5f5341a2d8702d44ca3d5d4a351bb688"
        "74a57f4bf834eaae3fac7deba4ac0fc2a0532919089a077bd8dbc4371aa10b5c"
        "3998665cb0c9f7435f59e79e6b4c21e10dae469ee3101306057d99e679d38943"
        "a131e08a885cacfb896b4c29ec286dd7306b3806e9060c7964326dfd71888e3b"
        "ce921f8ee0b64e22fc0b7ef4c13f18d842e7a684de9d05e8e33a2fd78e70d2ae"
        "5b74e927636b6825dc1aa13c99576208f4e69cc40310854082c18df34acd6920"
        "2e1e7f4a9e1fc7b7a99a6403f2d6d34a4e21b718655603408bcf4565a9e35c1b"
        "57f4f84421a009aa98aa32924dc0a32dac95909370b1409db1e87c066127aefd"
        "567dafcc448310675e8e03f8045acd7c275d9cc0ace119632fb641d17a438ae5"
        "4bf376be425ae4540ebf367e5c8f48964cf2fdcb04984c3efca85cf3a07782fc"
        "1191a4e77601e7762182756724f253ea2ea103c8278625e43d7da7c149858fc4"
        "b48d44c8615ac81ea64fc7f77a18edb91073c31fa53e18322d4a24d518ad17b5"
        "1a03cd2c3899ad9f18892e83d4103041b5bde9bc95ab89ca91e1c34b440ce419"
        "3fb63265825146dbd1ddc74a6f3266aa58c70450933f09422ef489817d9585e4"
        "0980ef3c85fd00a4e9eee5f5669d2002d5d777b3d34c4b4ba23b948c03b122ab"
        "b8e471da50869ad2221883e0f9e4f7e5ee9ada9dce678e2df18f8f4e64857862"
        "f9cd7882b94ee6ab3d3661dc930851539fdb601e7f1498bb54596368ca2db9e6"
        "6a660a9d3a5e08be566e9a0dbc11b42a9ab87eb96f31971c2adfa05be5df9299"
        "b1713c5c1ef6d30a882053d4c6caef991c316c0be64af8a8cfd6c002479c46c0"
        "756b69d3370798f1746b179d059cfce8a8ec0a8dc5f36b87e91e72357859d3af"
        "636e6fca828415b760064a06ced4bbc220b84aa067a08a8ff8cdefc3b51078d4"
        "7c2d281b69a742f80d2a20389e03ec45e79f621c8b8bbcc59c0aaed4f2ee7d80"
        "befaffa2447bb36e9a6f6bd76954708fcf131484825bff9cf3b2361700ed1357"
        "5f141d8b155b5017960692a1eea074764a08db2e8352eda865705fdae521dc91"
        "81fa37c3979bac85a2ea25c201d05bc6cc277284ddaed8194ce0cb5e63f7dd9b"
        "2a7f23a789ec912fae7393bd7a2a6bcd4260fc27290c4a40aedbedfe95616f1e"
        "99887c5b67aa80117411e637fd9d30e5d12f1d5ef882e7b729ba1fe56078484e"
        "22b7aba93b33cbff290d9894b210a1361035cbdfa412c6261a1fe4829b6f8769"
        "3e65568ff42d097789d5540ab8b657898808b0fa4a47fc24ddb35f30878636f3"
        "cddfb5e119759c413336524d44b57b7b47b72509ab9e19d508b63eb6ee278715"
        "040676386f22f6fd3163c8fb16656ff96f7d2ece18e52e0a79f5f99f3be3b56c"
        "2fd3b35784c871e725c5071cbad102f58278c0e236346dcb119ff27a0489e2d8"
        "80f28c33b53850949a5436257335b3090f6046254ba148ecbafc33633204ff8f"
        "f061dfc17ec3df0ab14a77d4e5f02a95c631fd16aa3c339ea8dcb5498b36e131"
        "b82f48707839c0f701e288990f3dd45a1fd2c6356b71a23a2b676b4a7f9512d7"
        "cce461c901eb7ca30dc528bc5008d117b22a701331390b382abda0e70a5d546a"
        "9658ed9c893d7d9d1fc09b5479a53c2a8cc11e52238c270846dacb0fdfeecd28"
        "bd7d5d3e2bd27fd2fcadf24dad41d39ee424d0de55f4a735ed1f159c2c48d73e"
        "06b367e2ae4d27286782980c8ab3f9a0ac618d2e96495771bec56f26d16130b9"
        "301b962ea5f56e62e75bd483c4f84b36609dba19ae6d0b44b8a4d53b6456483a"
        "ac29337a98ff13f1e3c0e48e2b344f6ed457b2528030a1d5478f816be54e2ea6"
        "733f2cb6ca7ace84ac3329696a54281f83d0181c8cff080db628e59771d5b03e"
        "1e598e5e0980e0eb1310e221ef2fed2c19117ee9ee1060f423b64bb2e01afb28"
        "d6691b07d54bbf31d47f42c0ad85acf8a088b862a5a06f5aece7e5949fb44a19"
        "878a299ccd14501089281e3ad0f8c4da1e3b2d81a6ef7e9b62f3b8280c7a1fbb"
        "9342c8ca0e55644179a131e93fe003deade5269e6bcf038e7698719f63a0a6fc"
        "189fa2fa8eae78dcbd2278d954520f31988079be62d86e2d107c4c495310d5c7"
        "1a7753e1643b334a392ae0a84906003a7c45574b239737f81ccc5fba2c210562"
        "8b57d7e168598a459f496785e81ef159e035f858e8005df393b5b19f31faf7fc"
        "e2234949dfdee30ba578061f8cefdcc9b31216f85f499448cf1b9504b70bbfdb"
        "96d661f71b8fe571b426e9c731ef797caa8c8ded20399fc2df345787bcbd6db4"
        "8e12cb254fb78a0cf62e9cd2d3b315615330211f1f34918e3365e6a2069df74b"
        "3da65d1b3a520ed8128774a59f23da68dffe98e96126008fa4dd4262eb1194d7"
        "d47d4c5111f29e17259f41cf891145330acf0c8c90716b2c826b9084fb0c54a0"
        "5f7b66f307a8d7de6ea47db785ca076835f14b2cce77fb1d50ea6816b1eee52a"
        "902b886ae365055a344d735240ca371600d6ab72331a38f47df38bdbdfcc7cdc"
        "9af92839b0a51ec4536c7b9e81ab2e38628ce5d7d01fdc86f7983dbf4466735e"
        "718412ecbaea4407de55d412a69eeebb32561b323e3a96b6bfdbcad45ef4cd0c"
        "fbd65ce2aaf2fee8498284418616b45831f7e5718b758f11c0085998fa3dbab5"
        "16ae215f69197ce7c2f267c8342157f8ff4729b79e8f147e93dca551c54bf437"
        "2df23f19973c84a46b4539a77cfe336a57752e26f5d2bbcd60d4785cc5b932ae"
        "da4b74ab2c1cd0d1e22e842e619dd2c1497f0d93009f00749e775ff0f8caa82c"
        "2093f3275276a39e22b017649182ec88f130cbb4f422c1b205ea45b4c981497d"
        "4a1972976b0a9ce260f9eb1464a512c3323a90ad0863eee3cf28348f42b4b41f"
        "842480d59054e331885002f26a26839d9a4064323b682b7cb2c78bab67c06999"
        "b6fe200b9d418d91b852d4a9b550c9d74f88df2538b09b0380a72661e2b5c650"
        "4ceebf907451735bb3f5dae53917b99674741e82b474f762579b628767a55569"
        "e11f2a8cc9ed19985e714449dda5706b8a87d78e40a83bec6b4bce1c6f826855"
        "de9ba8f853eb73a32b4afe76d901ea3d9ca14484527f2d07a025aa3d6669c2c2"
        "ff765a1c3ac9ce6fba938f6f20c23267c7060a94a7420d429b136938395c52fb"
        "c0256e9433b72f7291bc83fbe85acbc3514b8da0b3cd9e30518704b644fd4516"
        "184646bf9f661a98ff7e1962e122959a59ce4e33833544b8674959c7de4e3b1f"
        "c85be9db0960d291129f59cea1eca7d74c0d8d25e2aaaf30f28db5eb42d23ed7"
        "d8985697b7e0dacd518916bbf00bdb3044fb67f75bb70a79b52cf33e586f418a"
        "f783d50baec6e80eccfb356ac8e22207f392b66b09f246c48b0f275d11f07889"
        "5c8407e842a2ad7bb49a4becdde461141f7f2acd4d91ea908506756a10dcef22"
        "60373ca13f88789c7f3c1e041ae148d80256ecd96804bedfc97b974681890b24"
        "1d9b701b0c67b64896f658bdfe9506ed02c52c7da14264b9449147e4260ab22e"
        "265ffab1f438a58566ca549fc5e6744be291c308abcb4db6240aa1783f976c59"
        "de806c4c14f65e28919233e22d35b17ab7a1e4c85c7f67f38ae46d931cd851d7"
        "0e54f58cdd4a3eab53372b4fc05e552bd41f362106b69bbbd0b6232d9767fa29"
        "86d61c983de76fa00b4aa4a0e03c7b0c38bb111e1955e0fbad81a2e5e37d4505"
        "5084af96045689a1b77ea8c226100481eac3a5604bbced1a07a4d56b52952d37"
        "b26c5d291639ae39d3de660077157d2a67b6417dd69cb0db7bb1059bc3aec085"
        "9b68f131a276b4867d52b48fb67585cc5c26f61399e525c2f2b3c4625e9e94c0"
        "645f624cff49db8ea138b56c67afdde16f65bac35b331eea783380f81d9aa091"
        "9b6f309a5ed79268e11b485b5d3d5b69dc5036407e6870dbb47cd49b9de894bb"
        "c93386eb35f0e19af32b374c73fb70b04283c64e0c27c996f40adaa56e337961"
        "0ba1f6370170b7ff0ea394482302a36fcef576210ba4df9de8c67d4e467a1a8e"
        "7599648b6edf6e6d89089ce0a8041816337f71d2c775a5659b018742042fb64f"
        "a1cd43fdc261536989fdd5ce21f3412e2ebdfa80f4626004f384861817a1c36a"
        "7994205655447ef33d68808946e275853e0638ef777b871e0eefc7bfbdaba684"
        "db58311dd4642a8f9ab81512cbfa622c8b065579137f8f58570cf1dae2b9518d"
        "5a089f1f5fbb8dc5f72252c503c229693f6c03be6a0e4d52af9d1d5d5e3a5c43"
        "7d5209ca7519fe80664927b742d01ba9614c93a0c4f2c2a66127473f9e241abd"
        "c79a282d8b36e30090029a36989f580958a2d2c8ef8da72ea23059db3acebb9d"
        "b13f526c376164faa0b8cdabf8da48b4bedc8078581fac4af02313b89b47f5a7"
        "163593462cb602f82885489b4d70a4fa46b8c53a5059f9e393a967bc7f80a080"
        "9237b844e3f22f59b4ebe790da08b97e95a756fe7640ec51e5c35b82e8c0801e"
        "2c040ce17a669cb726b63a09a6cba1e4724cbc3073d93ef5c21ddd039aaade8f"
        "5d69699617265777c6ac53ffb42dbe233d1c7d0c66f65cca659f236ac98e76fd"
        "757b0ea6a30ab739f3ebe5d6af67f8ebe037695d0e54eaed22e1fbb7dd0b3435"
        "09e8d6dcad9dfda48f9ba9c58dfa8f9c3015ff4d64513e049cc4e0ff1a80757e"
        "0aa91087b3d1ad2404569df94e815e6821045056a388e72dd898629d9bb50cf5"
        "1a425b448e5ba3edb3285b22ab4f1a2cb112b5ba61a25993b5cb4319b10e7bba"
        "4d396f19e7a670bf31a08cad44ca06bfaf31acf6e873d69d2f82eab57013b444"
        "eabe707d1822be5f9123bf539e567b2731a2059a5b1132eb60d9555451184d1b"
        "f9afb26cd5b75ca74f3d223384ab325b72eada8f58ce37283ec4430afbeda8f6"
        "13f5b73ce3449920640a59059b38c7951e05a3125448427ff9012c4452fd3887"
        "d3a892c44c31673a3db587b345cbf61315b5f227c37544bfd4934ffac35bd68d"
        "1c6bd430f85c25e1cc97bb9632cf99aea56c6f53f0b31b5c01abbd6762e5f802"
        "ab421481dc8ea1842333ea95b818ab68a779d6858d0cd33c75a3a99a3991b825"
        "0c320f9174729aeb30ccd85a39da4b58da45def7034fa682ddf77d4b93b66d58"
        "385583e479abe2a40b55fdd8ab657b7f2ab603d14da963008cc500550ca5082d"
        "988cd58d49158e13864f8b1c562b4d70673372f346747c25af67211c60ca9c70"
        "4d4cd6e691ac702fed398362e7b9f524095ac6cb2f192817541c1ea4f589d476"
        "e69df35eb9f80a884d5326152fbf75dda4da405cbf7ebce823acba8e2408645a"
        "47acd624bc304473991d997750e046563dcb43cea92cf012546b21ff572b90c1"
        "8d5dee66dd0d6f94ab47b21b96c5f64c85a9c060198ef2bdacf757d12dab026a"
        "d862309b7a9943795030eb626f5c296fecdba92f744632da7c7357b1e4c2753c"
        "ad49baf9dc2476f3c760de3298cb4b46b6accafb9bbb27e81a86528176ba8fbb"
        "91a24632f9be36b59b7c9d7698c745b1a6546c5188727010a0ce5e728f2132e8"
        "ab01565b092fecd1be3218244a2a9d938b31684d2038861397e5d8d74f46dcb6"
        "e2048ea3d085d73b21de1b1604f951a5601b4a2c2b17af9ccb533146d9ed1900"
        "87da5726be1cb82a6014e8bd28e819403fb8aba5ac47ef122de345583d6591f1"
        "bb06b8654469063a8b9d35928d882e8f42ddd24a9b467e9af110e36bc47d584e"
        "c703709d3ee19ff04c89df1000ecef390010e449cb0c8b6514036b9551d0bc4f"
        "5a008d641784f6fee332b13169375531601db3ab911b721f1906b50ec031220b"
        "aceec3d35633f59c7ec571959cc6e3e382946c3aa4bdefa006aa7772307b7eaf"
        "b96d3c82d4b188d4abd8db4e08ade4e218c488ab4c43bc8ac546ea2926fe71f6"
        "844457060415cbd8cdaeec6d0d4b9e3493b8ed47c97ccdb5d0d7833abbdff167"
        "f40d3129990ce29d7ed5885b235f1128c657d72534afb93c29fd562c5aea8d1c"
        "e117075c39e6b03d25b462a0b6e616d123a6af9c5731d2d19a30302993033471"
        "b380dabad24b77012c579e13fd3127ed513dff8161dd7446c33e7362661ed47d"
        "441a4b5c93c8b3c9e27339fde0da851e258a84a53548977fbaa6bafd859b332a"
        "914cc5445b80878c97f68c64e7180d903ed55b1e3eff27776cbfab0eb799f16c"
        "a9043b9ff6434420264538a15d782f357f1c854a8d1ec78b71ec540395332692"
        "7f212ba1c6c62c360eff696b43ca49574c2e72971fd21f9ddb1382db7630b6ff"
        "ca8161693137e96b15d0557f493169f04bd381efce2ffec2cb6e91ee7de51cfe"
        "2d17026fb499d0533e606e445b7381b9cfe20567a6b83605bc0103c7c99def75"
        "cfe9baea1448db45a545d372cf66603967f21e2c803393893f32f6f4f2ae64ab"
        "6161641ab8c1b33943e64248e41e74d9ec9407cd1fb348e4c870f31060b00ec0"
        "4898cf0337b26b76da11f2e8b24828f63127d910c8b66fae1a75abd116033eb1"
        "ad42cc0fe60e5155b0c87b7a6f51e04b3024e86b3417ce469b6f5bd938f078b4"
        "d27ea20f583388ec6f88dc5842d7e2b829d7d69db03a6d7f5c4bbeba577f7270"
        "9b4deb755716191800f75f30e04a28f56329ee593df4c73c0dffdb0ba4bbe5dd"
        "8e6ec72a377871a0e43be335e74953fd8ac53cca69c83d9cc57d7b0a76e7e778"
        "809c24825a2035a8872249d2580b149cb72999b53a883e5c1ac21cf8883778f5"
        "a56b2fce896841180d9b768f0fb73bce9385968097c9f9fcbf781dad2394621e"
        "ce13365d997b55752263a3c934394fd5a044209967b30f1848136bd08862f136"
        "d49084342f0a8f62955622ccbd06a657e220c759afc17199f5c56ed56d39b4bc"
        "b42923e7bc166b39eced20f4fbfe861beda807cdcf4c01cd306fe74288d87b0a"
        "7335db21f77e36864e72680e7463265ceb3bc9c5d18442790647317b80d5b576"
        "c27b2c012a7620e30cb3b41bc6659ba9ed762ebfd8cccfb72d87611a5b432740"
        "8072ef39dacac89a4539eb2284d02f0d5d48280d19c91dbff67bca024121b8ec"
        "8cdd7b78d5ae3fa6450132cf4222441dbcd5b9a7c485918fc9a17e4ceb379075"
        "47a67b812f7fa5cfb283fbb308667898a6e02e8212a9aa1df7d9f5e04f58ac4e"
        "d00f1d3936b15804ed526b634bf99899ce74789c781c27dba3f7a7c303f9c09f"
        "080bfd37e525b971402d93540d2e8e2dfb4525d4ec8787255446f2bfc2f4f776"
        "7ea5da21a16d79ca5ab1b9215b46efb46779d8f089b491b7f2b28024fbd4f959"
        "e0750a33c03e7b19a5af3eb768721183098ea95d2c16e8c374090a64c24c129d"
        "b715c186476d8587dac4a79e563b7f5afcb34331cbfcd42bbbb7a2c356b94fb8"
        "bfff2b88e07a5e786667e8a912ed061b2c265eeaa63e3c7f65cfdcbe8c9d9be9"
        "31cf47fa65b2794f8efdda7cab899513477f143a65c65fe2f373e304a4c404d6"
        "ae2d598a0293bfad58f2814ff649d65dd4ae543e064c29138660aaa1b13bb914"
        "91509c55d539c02443ac8bfd6cbc6609a2519d37b939359d6bb257fd2295ff73"
        "50f7b6cc593c775b34a117dd3cea5640b4c2d1dc6b8d9cb187332f4c288de7cd"
        "ca7fd398c384be4c66924fe32b85dc31885a5c4d1454e28bcc4925411dbbaf3a"
        "bb5bd602a1499dd8e8d46e51e909c918eb894f44a8477b0d9aa3542ff9bbaa01"
        "570fe2f0f1fcb1b3cdd661eaf975fd5f5fc5b5e3cc4fd2bae0411aa80ad28af3"
        "6e9ecfbe3c38cb800dff3de967510252970f49655b13875bf15d4de93d3f9a74"
        "08fdbb6abaed7e075704f2856d7d0f3c4709e4acc164c06f3ae391428954abf2"
        "61f1f8b748bfb8c086e6418b3d64eec8a9f4c0e3598967f6cf3e452a2d07236a"
        "c10c93791ccbb6eb6926c6fdb7ab427897bd17d6d7f3faad4e3fb48d31568621"
        "9cc5b3f2c0f387ec9314b8b391464110ab67b1b0ffb74cfdefd6e311fbc62ace"
        "7915b37b79f90e68a1d75bb6c0c6b661f4b6d5fcc6e799ea85d6227415ca086c"
        "2d02c5898c904e27c0f11b55def01c0d5e0dfb823faf5c404efd91e2e0375bba"
        "7570cde397308665936f418774c1c539f9d1eaa5739ff823d2ad78f499518423"
        "ca5d1a3480c42609aeb47fcc2e114feec1c60639ad60d3d6a15e78b984302ffb"
        "7b287fb28a2f76ea7c745f1e64f29234e94c6291820d80108791ee933c0eb9f6"
        "9743ecbfa8198fbe83e5ed2f2760a2648783200994b3fb463b6850dde17ead87"
        "70166260863ada49ba423e2e1905791ad2e82d17e1a378c8776def2a38ac938a"
        "d65823d6cf9344bdb794806152ee462e62057b00c695e2c24c61b8706dfd8aad"
        "a438f339f9dc40a6ae5ab2f3336614973cb99c5d452f2b74cf8d75ed25abfc6a"
        "a8d27275fc99d2f4e1b473202b45670ce6cced968793e64bf23cad3b6ee22013"
        "3d42fdef9cfe30f7f141386560f13e79e38f9a2e56e2a25839cc08ee87a9b062"
        "63fa14a09a2ab9874cf4442fa54b1bb51a7169355c25aaa111dbd03fa0b2dffe"
        "dba13d680a0bdd2457b2a5ff79d07e77d3d2dbd86a4cc8e88468bfe81f17c095"
        "2214cf1d119907e7e8d030eee8467dc3b2a26aa0e74193355c4f4e4a13d95ce6"
        "eab46e362f94430fd77563669883399ec862eced09885e39ac8bef01bbbf7f42"
        "5acaad36732a27de3281d73267cdec3e479ec5ca7596466d4f20135adbfc2590"
        "775bfd4b63e7465d88f5faf402e24a2d0c7cf29f9c9c68def046b61870b9fea7"
        "f7dfa40e76743fe036ba2bd4d00dbe70003efe0fb49583b41f10db5ce49d8c0f"
        "3974fab0197c7f45b85efc6df50a975832afed90b2b0b7824c0e58f6d2abf4d6"
        "1e63972e1e68133f1c66b537c11a76c6e0748feb644196d3181ba0759536004c"
        "a1d5179c0395cd65f3adfc1d0752dcf94c7eed0806e110ca7d698c5c61aba47f"
        "73e8cf3fc5c764c4b5cf548672830c3c1e0b7a685d2c88b2fe627962cbf0a2e9"
        "f95bf474c88483dbd7d93dc9a46406a3e239054359d453532d62e5269ebc5eff"
        "761f54cf2bd223de0d11c1f0fef26e108c5d1017c7d3b40fcf359fc16e500231"
        "e6bd5313b27e9ef5675b36cb2cebb58e83fcb73bc862117ee2b0ffb1abf3c944"
        "1221f7ad96f2cb4610d4b4a8937e73f24d63e25229f6e9ad71874426f0510708"
        "f1e125e2efc2cd0c83373523f138a05f2d0c4ee5c8bd6e4fa7f6952f6cc11bb6"
        "88eecce09ad993a96ce80ef83b3fc0b76824c9d77f31d772edcc1a4afdcb1d8d"
        "04785ea5b657df5253e34af67fc599d42b6533bd59ec87ac2666afd9008f5dc9"
        "8d2b85dfa2be61dbfdf240c2b39c1a8356f5d782125d61136ec693c245b44f70"
        "689ae76c49e1ac4a5a3a41c776a5df97c24c99ddc07f83a651e49f3435f3a131"
        "000ba5515b6ab54c2fca13c56293dcfd2ca65de8baee47e2e90016eb4f272946"
        "046bb3dcdbf48245f02142585f72e7a76da6329e7496bd93edbefc6c07853e78"
        "a95db9dd120760141cf6871eabd3d1bbbf6f52dd01e7cf156d8da11cb78dc34b"
        "a8813317ffbd0c0cef46907d0e9c393f285159344885179691cf44282e43e046"
        "a7dade1522d6fb40244ae57be6edcce653114583021a5a66fb74e4fe5b1db45f"
        "916036c706620b58be4299f58b30891210f64b4ef37467e850a94be76743d2ae"
        "4367f62a0288386f071e2e7a7f5b5795996fb7dda047804da38ee088dddac308"
        "1df8e9c1c04c48567476b2fa8777a36c34927e89704e042c4789aed7cf805c35"
        "86463e88c05017bf8f7aac67429e98b0492fafbac518a8d0539c09d682e65717"
        "59a539a925582215b860af490aab1d51170e5f78f70823e72e1973b8bc289402"
        "17a50e6cdd7ebe1c56a048c0bda9708e78e053d1b7271f2e08a54284c00b0701"
        "e92f7c47a13830341da2296871b3832e558ab949f6720c1f611f0e752e2f9d1d"
        "d427e06fe9926caea3a5aa65eaeb2c7e83be0fcfc5b6d44c09aea347a5f0b22c"
        "879fac4ad1ad421241a4ff2bd8675ff982030b3d1ac582119fdfa22657667402"
        "976e39bf6d72bc86076ea1dfde55187586ea629727316a9f0525e22c7594288f"
        "30b5a0e3613d4d88241ecb6c1ac26f2480f56331b20d3f966b2e02dfd6876d74"
        "e6129d9d9d80265fca98a25ef14c040e3738127a4ce8d82e6ce18aea8a760653"
        "87bfd73887e10e4ccda164e96b2eeaa66d3bccfc6db291485588c6fae67d42c3"
        "db3a93c1a75672627ca96d0efe12463d534ebe168d37e462aa252d79f9eefc07"
        "e11a8a01bbf8abc6bde69d1148f25f435d985089ae03c3fcd7031c91b797b3e3"
        "38d04ab24371da6c31dde0ed33cdfa81565c6444e78a0bdd994522ed16ea6ab3"
        "d48cf7e914740292d3d63a6023144b75812bca778207ab72e69d9d2cf11738d9"
        "c8bdf0994e67270de8126dc5a315f044334a9a0a4043639c13ed8aa7fb5091c8"
        "74345fa2c286b4e8837897443d1325f745e8a9c4c1b4642b6ed6ce943cedfd36"
        "637170360fc599d7dc0a7dd7b56955f4250fb9751db26d6be22f598f16dd2131"
        "9b530ca1edf52471c914c61ade54e747f70b8b6d51524054a4ae904a5db906a2"
        "481e111b1a0e508c5e3d09753c23f61ce8bafec48b04c7eac3fd59713a997ac4"
        "39454887edf32cb660eeeac5e3513a34676bbceabd714ebc9a25d07cbcc59338"
        "08914c08cc1aee579f27e4d3e3055eaec4c052cd3d20771ce45619436f6bc2e1"
        "1ef28f16aae06643a92cbd42f0e6f4b4e68f04e29a08d04619d808be53c8a19a"
        "e640589f44675ec5e081224d6cb18f1f8c9cf5ded122ff88319c74b14adf0163"
        "9260a1ce10f98636ab9e6eff4101cc3c98c3c6b4ad347e06cdcf53d673455795"
        "03af02c80a5b3b68cf3f63e0e8043ad3f90607a28edecbefb1d8c9e405023d0e"
        "b0ac48f504d5e2cab43c02af3e2212f98f974c0b50d541f078a3e7128a64ba47"
        "4403a58e6678d9ffadf886f7ef99ad64cafe20c203e0dda2a1248aeb1f8d70a7"
        "e281d314726136cedc736dcd17a0a464f0114bf70ac9a80b9a595bd7b71628af"
        "7a39198aa8354735c8f76b35a81351d4faf21918c34b434ed8b87f90ce8000df"
        "e5814657eb2e3924ce14b76bfc00200cb3d73fd9cc9c83baecdbfed46b6f8211"
        "53590da45df7abbfe7e87ed8a70e55ba964921f1783b71d04520e3fff8bf00bb"
        "ee54e05b76c5b4054d4e5c34fa20d1f4b8b147f0277ce38513508f5582d2e916"
        "37468cffffa18736e8139521d72ff4848aa6ae4b0943ee8ae0efaa15eeadeb46"
        "66fff15c95a068fce8b652ac81f060658d59c67c6a903903620c8f14352d69c8"
        "df0e2b018c696521c1224851ddf896688507ef515c818da102d1110306c8690d"
        "5ac5f62735a755bca8e1ee1670cb2f9f14bd8582d084606123830687593e00cb"
        "82a334c5dac59161dc64c2204c2e6b9d81fedaf0880832524f48b276e29f5430"
        "c87aa35d4ab7031fa66e985252e0ef13f63ec1f3bc40827385e3156f6d647f94"
        "59790e2800005f62aa63149ef42ffbff2a82bcbebc512ce1838311e05d5eed2f"
        "39529040f69d45c7633707caf125736a0ac3934ac974ac3c6267e4f4be835feb"
        "6ab698d3192fb78c14bfd0300b5a05714c88a4af9e971fb3de80d59cddcbb5f8"
        "0622bbf19c5a848c1bdfb4e6e59d00ab8317f81dec7509e70b32a58e11d16d61"
        "e71776142eb3bab6f5331703dd01292a7be70a4e7a7e232a6f025bb16df2218c"
        "7655e55414ad179a2cc67f7c5acfa1154e383d4efcded69421bb5ee07a3b19ca"
        "050c352681e212a93cbbd62660209f307c1d754b908e2ca3774825e80babece6"
        "65d1b0f63b40cfa1d1e26ceb8ef3fccf0c161ef705a0d493d2f0cb9806f1707c"
        "c37c7add668044819419df6a9a928f347597462064db9a2a8dfeaa36ace1c19b"
        "175724992705bf333b5d86a89dd1b3118792defc7e778b756f8d0a708fa47572"
        "ad789ddf6059567733e3bec053c926c524897ca09097e8686f3df77118237450"
        "ce3ab1aa6f7290d64898f0dc100d8d0d17e3103490cedb0d1d1e7b6c3dde3c11"
        "56d60902cbc15a93e30209eb10844472f5c9913e1cd78e14978e0b6a77c66b68"
        "c821c54bda0e032d54a5ff9b0f03b1def4bf1d29f51039ac3b34502770d1ab4c"
        "db3f6fab2bd9f4b9eeac2d54b1b534302c1e66db7ea381e6ed9c88ae560031cf"
        "bac45ec7b47307f0d0a1d9f433da36ab33f835b458982f83ae93a47cbfc3d4cc"
        "d3ef63e287ba22b257b5030a99fc70748a40babecf701f93f3594193d5130337"
        "bea22ba40e62a0f6fdaf68d0a9b1910f535c9377dcbd61b76ca788bab43d696d"
        "5f52e61be61b6b35ddf3534cde0924f6e83ad09ad324e65d335d9631c24a29b6"
        "897be2baadb715f011503c47228d280137a1e5abb7fbf1cf39426fa3944d7ffa"
        "0a8fd1de106e2ea797c601a7b594ccfd4eb5c1073acd171d73beb0894ec43081"
        "4366acd8f2a45eb933cd36aa9a5dee115a893f44860275cea350c7b15dd58c85"
        "aea1129326b1607d0ea368a1c37c9630f492302a4e8cef356db18e758b44801d"
        "ae8b708413eee88693b6aa662956a48b452ffdbcae78d1aba06e172c03e7d749"
        "c4cc9523b3849d30f26d258bb7f5c13cd5652d74dfacb8e063a9cd77df8c260b"
        "1d860a9de999def020452bd25f5e5a9834ee157e9b6c6aeb00d59b09fae216a3"
        "bae1332ad93544bde0e05d3d33e8b9b970321ee61121a7fafc7e6e1d87cad196"
        "87ee6f1719a793c9c061de1a8b197a1f8f54bcadc315e84997a3a13b0f41dc29"
        "de181e7878c6a663df66ac534382dd2cac7796f1787ea1b4a9d70fe399d6ea48"
        "0ca3ba9c24952355e564750add14e1e450b5ff4048753e6b64857e17b9479ef0"
        "82a4509b7a8062d754d0a12daede6a72de6480c3ae2a6a9e92dbd9a5e4b934af"
        "5ee244c1708002daa57c41d1007f58d786ed7897d2ddbbb5f3ac48c6fb8a71e0"
        "06113edb40d2cb1b1a650950d302730734d558a7332af769685af62c0f3bf60c"
        "188ea598f4bd2e53ed552e2d4e7ad913d8a3158b664243162110dde32b4e60df"
        "b0055d4df1b53edc7ee4148893be587bdbaa45e552dac2697182c183e24a934a"
        "4f0d6f2e2af903c069f3cbf2efeb8ed5ab843bec942a721c70b4b8a155f9cde7"
        "404baaa41542fe71b8fc6a93d71b2b3266bc753372cfad5e7ef255ab292f957f"
        "7f28f9888042782781ea10b5036d44ed06440113ad47eeced2a1a630a542e5e8"
        "e6326b0ae95c8ee6bcf7340e16c10a4d1a23368358c06982457c55c12d123abb"
        "c922ec6381d1f3ada7c5e00873074c59970ba31aab905f27b17484a27dbe1f1d"
        "e8ec1386688bb8be8f8037ae6271f7500c0eee481ec36181cb2b11b1a29afb1d"
        "0e6faaa7d202592bf593f75c2e42a77d47a275667f2d3dd9f6fa20720e475f4f"
        "f0952ee324ff518d966dc7525cef25cf81d9b54efb09133320a0e986d969413b"
        "57b3931ef783b246a76c5e3f48add886e77d79da86d67a0fb4a092de9cb04e4d"
        "db021f6697eebe39e77d7e3f891f356e1bd630e3e35737864da3b597c45d0c81"
        "10b8a2e00c3744e456206c78f8e0ac3a5da63237521314e06b13a67d03882d1b"
        "37626f1e6c0ccd4362f343e2b4398b49dbddf7332599701382f651328988a7f2"
        "0c2bc470f1d94ce75892ec0825eca20cff832b5b9bb54f850ad6ba707831af07"
        "2b00dc97a70d5c7289d6522ead816b6b8b17f3b05ad5577d04ccdfbfca93fe78"
        "cd958b5e810b1cf15704c1474ad9113be22a9291950676f187b0f1fa66023519"
        "af3403f3844708a1bebf3561aaa84aa9eadec3f59d4d9d15ab17e44a345f6bdc"
        "12f86f5b41c8a8c5fdcb1b6f469355df8128ed6a82550ef345b0ac46047deb33"
        "9547b15f1182b711eab7abdcc741faefedf82898c5fdb414b4f0fcfbff0889c3"
        "5b3f93fa4440f53bef6e4f2ae382b743b97d56c49d2efd64eb3396e92390c253"
        "5d94b9dd4382ebdc47ef1ded81bfb2b8368dfbca0b0295f5ca92322541299440"
        "c97317c6728b5a7fbbb57c3165e35462dfe91c1c82f04faf5d0b6e4613eb7af8"
        "7e71f146c3614f79173c4543d3d5e127be0b0b50851957f1ff984f2a881aeef6"
        "945c67430e0540b8b14d0cf4f5854d0713de9922c1e7009434f5631fba4c9efd"
        "2b22a0820135ffcd7883b714a2bb8387091445ddbd3b55226b2a96e166b3da5a"
        "3798cb0f10c3117f0d7d1fb671b4c42691e29ac242f46740d7365ef756e7f595"
        "d3db1e9b2486e01a6b4a9ac4df07d29c5221800c6a85c0b14bb8e5bbf3372158"
        "6ed3bd7a98699bf64ef3d34b985c7c179791aa40b925339fb725f2dd10974820"
        "356ce32e29ca387d445c65125a61e295243ce92777e7972f33576fe02fb204be"
        "3e1ef74eebf66fb74eb2e851c4c2090291ab8e8c0a3bbf0ea1241fabaa2f1764"
        "94c44731b1f25a21bacfff941ce4d926f69a88fb35728c899f5eebfc23706a8e"
        "58c45feb7a2ee9d736ab77e9620a031a53388db3a0e4db4c0ff337f701665658"
        "348987a6b6407c17ce378729726fba7b66f408afdc58d2b287ed8aad157fe5c9"
        "3482f1a7c1e4f142e46bba6b9496c146f21dfc31bcdc165c5098f0f52b15b4d9"
        "77a43182a5b32763d767018f4d45ca40a11b91208d81ed2fc2cc9dc5a7fcbc7d"
        "005e6307753faea197827e2f4a9bba301f4d429f7143ff20c7d9f6db49c18cd6"
        "ae447ac620dc39be581fa128a5d04e0596d2031bc54f5e2f6da17d7530d83725"
        "523274b3189f92438db0e7ef28b5605cd950a25ba359d088b5aa28a7a11c3d21"
        "579de0224973513ffd7f9ee380bc263bdfcbd79eba309cf6c1ad9e6c0649b2fe"
        "049147eac3f2221a9e0f725e23f91f762cec365048c8e7bc2bb6a7f51a8a13e3"
        "2465d50614bb1a888010ec86f712ee4e4fe0fb82703f973dc924149fbce43b5f"
        "fbba72a2de9d032b6a15c35906b0674544a95997bb75a577c372726d9bfac44e"
        "d5f8b8df297467a44b4f5f262b54be8f81f61793b792bbe3f72ad3d7f3b99b31"
        "24e52df1728d6920a72c73e09f4dadb601b747e63a8ba0e64da72c888d302724"
        "9b445676b6933c983639d6228b6053d4c8c44206160e9b9c9bd146f75539cc29"
        "e495b89517828711aa798a2d4ab19d9e3bfe9f2c2d0b281d66778f913db4485d"
        "592fe99fae6106c161d9aa09a8e84b1af0dcb99f14b2d90184f65dc3a2996460"
        "1c09c61cfa426e8a14f741cad216b6d004459c63cbd64170072b638ed2f4eee4"
        "dcef291adaa0e1cdfcc9f6df87207ed6fe16223f41b167ba06142c3f0260075a"
        "1ee7e87d9faba9a7793de057913241ac39b47ae490698c0f232926df2adaa805"
        "3e3ac9a55ec571771b30ecd4582ed26f2b61e0fde58484628af1e9f3ac02a618"
        "0a10c765c48311c058c2ba54cad30ffa2d38680659ee9b3e71ca6ca62f16e8e1"
        "ab3ed84eccf278d68ba0bfe770c10580f92d8e7a83f343c1928d6ac58d0a2a0c"
        "b19c1354cba2baf42def95dcf22f4584082148542e32c2ebc176fbecf754c2a5"
        "e83eb75df267de38656dab38a8f70360187342e46c7875572c8ce0cf77bc534f"
        "74d27af1862dfe3462ba32fd38d61be74e530d66bdcce19c4efef9b295ea31c0"
        "c2e5df26613c3348611ad5b5b563bbe0a0837edd5b1dcccc1e92350850bd07f8"
        "dfc32a74b5e636a27d231312f1cb2da532686757b100ac3117d18cbb68ac2335"
        "1bfda169de3aa5b3683830cec2a01e4b196bb1a5104bdbe90d62a7219d35c2f4"
        "0521ca925b5fe2c9226acdfded8623e955719ab4a139235284620596356abf47"
        "6baa639ba5ba160ddb88be23600d6ccfb3122b2b1101d4705e7c639aa5d035ff"
        "53778ec3c23c38c63a703de172a2116a4e186a2c347d3689d473c6d8347a4c97"
        "08c154f109c746fab105db5955e1a1d2aea4187309ca0bdf494ab9128748ba67"
        "3bf23b84ebbdd9c5d3c89ad68bd2d9367b2d0ffe897271c2ece50d9837054221"
        "1670bd1340b7b8006a0e88ad30a2a312aa85bf3372291e2770ac0458695a810d"
        "d398156b4ed684ef60b6c553ce7da0f2723c33d1036a5dcd944dfb30f2c07305"
        "532583173f044a2e0d4fa766cd2a6d7541955db4f872581bab8353bc48953939"
        "790bcb80e6be0d5c105637e5049b809880bf21babf29ae51b89c8bb6459ed9c6"
        "4fba614a4177aefdf061b813bde86cb1a3ab6cdfa1ca54bf5070883e95af617c"
        "c042f304e37679073f324bf61bc2f4b99b4f3e5271311af9b49ea1b94907deb2"
        "65c94036af92c1155f435937bc894de75319a4950f0fae85871dd2d0bc54b7c1"
        "16cfe0223d65a4a7f8083a65b6b9964a31c1c985dab1bce47399b6365ad37a16"
        "dc24cf7581080b42ebea96f53b1ab9685cccfe38376a49f80a4f657ad9e5fe85"
        "1ae18101693c27b7e60dcf9df280ed26875f5a37081a0de21b4227d240b5245b"
        "25bd2ccc92a25cb6892b120e0d99315df1f187e6148359b04125c71f197a3d2c"
        "6ab8bc4f75b6274789c4125534a8bbf710bc22a16decc09797a1753a80b9d9b9"
        "3469d33d4c422370cfb8b82fad02df01ebe331db9c1fe49e7887a4e0ac451d15"
        "c2476271b4ab30f4910639bc0cbc027ab11d81f536fbc0e2b5dd40f899c5883b"
        "cbd2fd7a2b59ebb1e1f9b39c0ec8e9f66ef15ffd42a12892296de1fbecbf2e99"
        "dc384b76173eb766979325a503ae0f91aeb87adedbe629733b35d0898394f646"
        "20e9f1080c243ca724eec24ee946ab5317e85e11c45be48cc366df7cabb8ab52"
        "7fc8057ea1e27c2fba24333bb9718d8225e5a31320c7b27c1fef2531dff56978"
        "e3fd8f6a40c0bcabf6be45c034fe426f0f9223cc8dd9709ab6587d6c4f32ac74"
        "6cb74b1406ac724ccb803ac6cdf23c779defda97abc6619f0a9757aee5304456"
        "d8e7faa470df0d703e6d7427185b47aec091ce5e0b2026fdb37ab1b5ec5d3a0b"
        "240766f28d6bfad302799e21b7cd423936de4aff7487e791181015e9a04e82ee"
        "d14a8f028d9d16bc446c3442fa78f39ce1686b1e19e4a0480f227c844ad7ce7a"
        "40185f44de4b779dee36f47c6ed77991f1489b2be1a81b073428f943193b2468"
        "fa25ec5da22a18636a205d7c2b8f1babdddd560fb0e35154a98cb2903adc3a93"
        "6967ce72c9d251a375d4324572f8341fa4f022111c344df5e4ccad436c6d5217"
        "60a38e97ae7142c788228877b3b2f595ab2c713712f5cc2c81c6522d0a4cc56e"
        "ae86b299ec1949ecb52972d98aaa3377c69b827ac2772a33e8b1749b9fd8936e"
        "af008b08312342f02990b9644c14ec60ef5c2703546398c0e2e8214195c630a7"
        "9c09a1589ac6c30577ec12ac93110c1b1fd1306d0390dabec31b904e7fe82812"
        "9fd506713b19e43519d8d27507bd786ba30844a0c9bf3e1998308d20553c7844"
        "e5f51a5bc38a8c66a6253cd67e8bf8544df650207c0ce2806b78b0edd97fb561"
        "afa16cc9ba12b78b7257f6f280e0870756aadbb15b1e2bbd35e47edd87b16d26"
        "2d386c4a4230a63f8e4ee71cb50ff397dfcda45e682fdc60e9a872bd60b44eb1"
        "d2db54636cbde87bfba4b549d6e01abd337947f019253ddc42946e69adbe1c1d"
        "0ee8a10a5c6159cf62432bfda6c75b220975c16a60b86980777608d30641e587"
        "8534d58f28ebc6731e568d3feb0981a0bd73461b197ccd87a931ce84c8272ff6"
        "8786504004d838931ecb8b1755d7fad74f0807a0db648c7a818d8eb8f985a44f"
        "af55b0b3906f483d96996f06908f485790d2acbdfac87f9b3ef199f51a5b54bc"
        "b2a1fae4804018ebf1e09662f37f434e953779c579f5378a373e8c579b3527fc"
        "49cf63d35a9c16519e54a8b4057c42f4c10f6fe67e872d87f4dc1c5755b5cebe"
        "dab170a6ed6f10ecc61d22aacf6e016efe758f7ecf3f141158ff659631c3bf7e"
        "f68f22dc940c4431d2a0ce0a533bb0aee8285071da6f09fa9080a422bcb0d079"
        "f6e913ae9989409ec5f664b188ab968b22c40abe8a4d295b80cccd94165dafdd"
        "d2bf3a2a30a3f030d248cf9367895f447565a50ea29252617a599dfa2a097082"
        "b254b96a9d4fd64f2669bbf995aa44df32971c6b8e100dd520e5f26daf6f137a"
        "6a824abb2fc6b87b177a791563798b819ff18ab25db7e12f9a4e3d99fa63e898"
        "5f2930c34e3171b665c0aa454eb8e5f0bcfb50ec97d54248adb703728689348f"
        "d96f0e30b1d210d05206daf52134dc1d4da0175c4cb4a5f9ac0f3df712bfcbe0"
        "ddb6152b3b2c7b73924a21f597033eb7f3cc1767cdfd8dac02ae2ac4ce0d4daf"
        "7c11cb0d27f8ed0f4490c2c04c849cb2e3b4572044e4d3611ccf6027e5da4778"
        "eef8f89852594753dddf2bd2d83da8f416456b43bad0136195cbd2c0130f3aa2"
        "7f744f3909775fa9f4e545d7948dd00894f3dc3c230104765261852c0c633c2d"
        "1285873ddcf58cef9a4db416af3ae12e7188ad93f998c624cee41d8518b3b002"
        "b3cae4b222066019af09eb8416874c7b0e4e81243225603a2d08b418d3f91835"
        "ae987a7e0357d2278cfa563e8ca68ae303f6bed995e0f7343bf498fdcbe91ea1"
        "211499a3e38a6469bdd0a024d787eb296c1959132007cac39274276a00dab8f9"
        "c8fa28de72f5d3ebd909e964fe215810aea8ee8aa910c2fde8c9e156c8c7e7c3"
        "714113032c87362d46dbe25a6fd95cf08f230531a9b6aeb7b346cbd462ee7355"
        "99390ee8a9d52fc26f754327339db69b57a2545c6d164c667e5a3cf4b7d653a3"
        "9ee9c9d668a62894c35847e7dcfcaa15b9a091cf7222606169e3b9e9890243d0"
        "5c3a3002d9a72b29c911ef3b293114de8da2c59c93938a9113a34d5d583dd8db"
        "9c9661adb36ecbc4fe838ef4d84e598a1b730bedc8ddac46dd8eebbd70e68d07"
        "5b82b87db5c3c2c73dbf75e994878c013445bcb34864da2eaf4d51d5c6c6e74a"
        "b1e24d928dfee9d9c451b7b338b15023407c832b443e5553e9b98fa997c1686b"
        "6c8427848fea67b2e306a4ba1d4c9a81b77737b609724893d7b72a426464f1c4"
        "aeff85b96027caea5b8f34bf762571260ae437c5aaa15d9b21bb8dcba7fc7b0b"
        "743e1655568b56295a381d6b386397d80f8642dff1534274b107453bcde5fc36"
        "7b746e89de2535998d5c4414cf7c9c44b67eaa2c0ca25dd5ec21f264c4ef4baf"
        "00ea0f91f735ce2c0802829de2a770f1b92e1aabd7edc0d04610413da4f6a814"
        "e3a14e94e8f7b0626a491826e17317ac14449b3764a570016ae955f912b83139"
        "8c72724c60438de2f8f06451af2986935c7f6d60e427a240e209fe31ec4411fe"
        "d4bcaa705d995790bcce5143824f954c8053081b50501672b535fe7fecdd1a17"
        "8c3f02fe19b7db140eddb216fbd9fc97c5dcd25d00c4a0f97d1ad8dc1152775a"
        "8d6e49d722ecc4d8e1df5c2786ff9fae841fc97beb013e69443dd2833438bc89"
        "c4dae39a9300c97cd00ae27c6eb1a6a474cd559ed03624a2a0dcc7cdbe480bbc"
        "e0ed9eb5b375df8e9afc666334e7e1ed4ae6975b70e7393d77190c71590573c6"
        "5a7ea561d1e4d575d2c97780dee55b2608d1d79d9890c9cbf39abb3c8fc2b68b"
        "e71e8fda982ca3ac0146d315cdb0eef6fe95f104f64163d800245a0f1f8508ae"
        "b1b249a988889d8058d03bc13e81d37801d9a301cc3352d8d3ecea5a24ecd75a"
        "9f92a687dbdadd794d95f5f21ec9c114f6e42edd0377236a71187e3e1634d3a5"
        "ef5746de6e8583b7e5740d528ce49ba0844c3275f410d06918242633ed630aef"
        "4e83c5dca6684473c675ad44e678291cdbaa2660765b2f07f121d0ad8c1c722e"
        "de10e213198998672338920b6f0dc47c622949a9ecbfcba7f491cac6a1660010"
        "6d7e2f4a1d325a323ec35eb10fe41eceb713a2b0f23c7bfe91170c4053533053"
        "2093f87129c984417a5c1c4bf8601617e4ba32771d1a73577f9c9be047d527a9"
        "ae891dd1e74955993b82cb6f576d52486225bee4c94fbf1047b44951eb206e03"
        "61343e6cb7bbf55b34ed908f2a237b4b0821f8d7f7c9bc5c6acbce36e0418056"
        "7c97d95545cf907e1776cd73d82e94ee65388b0ea04069fadaa3c9153893d730"
        "bf154c4d3a82a1f70155dcd985af026b7d4c49472a22c45a6761eb2da89300bb"
        "4a051a7f16ad44a71ef3afbbb58bcb1f6fe43a4141036b0188aec52dc2e4effd"
        "59c4e8ec4da12d64a38e81adfbcde821f13140db4c500fb6fd38b190ac59b205"
        "c3c0dbfb08754516f47664d2a47d10edc24a86d25f7964e88c602e680d3cad7f"
        "e99ce0107c0424bb839d67c4cb0a7439d62b7df1220c72be5f6324a2be74af9f"
        "4210bba4baf37a184c8bc52402b4f075837fca3c737f063877d61129102742d7"
        "710043dd2787ca9b456e90aa82dbd9e6fb3ee45b29f146db966b61e0aa5ea19a"
        "927b9a597952ddb24f0dc9d9f0fdcc3fd461df67344c2eb3240dc1b04e15e3dc"
        "fe03cb99690a78b786ad3bb48e1520da4ffb3e4596ea83583970a4a3a9e8fdf6"
        "cd39b2fe000417147fb0b19cf391f86ba180ef81a902aaaae8d0fe84a6987a0e"
        "439c88e958ae1977d794f5c9e67872165e6ac91ab7a3018993b16f91f8c1461e"
        "d1043d08a99f01b1f7de70d186f0d4ba6f18bcfbefcb7d4d799b0ca8528dd456"
        "8cceea8a139604804f4e3981b28595a0f0bb7ce30d03abcb5c16842a63fbfe4f"
        "5319be90ca3e165553e9b5d91f1ea7e8b2ec9acafe7b327b495863a41f696962"
        "c80ff4755e2510edc2e47e530e774e800f9f17d0a93324b30dc83c06f24d78a0"
        "e48a74119045857121f109412db7770697e828a8e324c2e65252d31533a3bdec"
        "870aec8f1c10fc7fb31c52e0382886f55ec0b8f8152686fa3efef29e8b41fb1c"
        "4b89727157e280f379c93950546b5e482158515c82f458a1fa0c436e8d533def"
        "03707d25f4db6937a82b257ceda7c7ba73713d62ddb26d27092e502047018322"
        "22ae81b68f425441101bc3c674430eb79bf0a07b0d0bf726716a5943eaf107e5"
        "a61e4e2798d8ae6d10ae00932209be76d7c7f4e29812721283782317ee12c44a"
        "92ebaf5631f6375ab834332b2fd505b94581369da8934dba4da8a292d670b795"
        "387d5b3c76d4ca5491746e15c2c62cd8de8db8bb362b5b67c0e53842923dc17d"
        "5cf013b296eb5856c2f91ee8e920273f31ca23958a2849c1c516f9f52ad1c4b6"
        "320d4760730bc9fe278c4e45422acb44c60a22eac20094457009bfaef30aad40"
        "e30a12480097bd435c2611671b863ad24631b4f56eca660ac435555cdcb90585"
        "ef90d17968f2a82ce5b899a4d86f4b57744314326a62fc16b7419706ba795034"
        "ef5170470b44aa5a9b8d4291e356709de99ee4e0e7e202294abea1ee25a961b7"
        "e4b160c68f4008bfc95223135a7dc87f42ade0bd803332f01891d3df4d9707fd"
        "6af0af2e71f2504235b536ce7170ba285fd2a4c1373804e7167e97047ef3283c"
    ),
}
VECTOR_157_KEY_GEN_PUBLISHED = {
    "skSeed": "d08bb6f89d7de5cd278a63db307e7b1e03b451581f4c96d2",
    "skPrf": "fc2a0a9952b69f67b0d6f36f9ffb7b187b5950b1a717c96c",
    "pkSeed": "dab8eb6860170221ce520c3a8eb37b0b1c5a2dc4af309f50",
    "pk": (
        "dab8eb6860170221ce520c3a8eb37b0b1c5a2dc4af309f50895b8a319ca3fa02"
        "6cd4d8a1f17f91746c32f85522bcba51"
    ),
}

# The seeds of Vectors 158 and 159 (§9.5 "Keys from seeds").
VECTOR_158_SEED = bytes(range(0x20))
VECTOR_159_SEED = bytes(range(0x20, 0x40))


def hkdf_sha384(ikm: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA384 (RFC 5869) with an empty salt (§9.5 "Keys from seeds")."""
    return hkdf_sha384_expand(hkdf_sha384_extract(b"", ikm), info, length)


def key_id(algorithm: int, public_key: bytes) -> bytes:
    """`SHA-256("SCP-KEY-ID-V1:" ‖ BE8(key_algorithm) ‖ public_key)` (§9.5)."""
    return hashlib.sha256(b"SCP-KEY-ID-V1:" + bytes([algorithm]) + public_key).digest()


KEY_ALGORITHM_COMPOSITE = 0x01
KEY_ALGORITHM_SLH_DSA = 0x02


def emit_recovery_and_seed_vectors() -> None:
    """Vectors 157 to 161 (§25.44).

    Vector 157 is NIST's ACVP SLH-DSA-SHA2-192s vector. This holds its
    published fields, pinned by the SHA-256 values spec 25 prints, recomputes
    the key-generation case's `pk` with `slh_keygen_internal`, reproduces the
    signature-verification case's signature from its `sk` and `addrnd` with
    `slh_sign` and verifies it with `slh_verify`, all written here against FIPS
    205, and checks that the verification fails once one byte of the message,
    the context, the public key or the signature changes.
    Vectors 158 and 159 derive a composite key and a recovery key from a
    32-byte seed under §9.5 "Keys from seeds": HKDF-SHA384, the FIPS 186-5
    A.2.1 reduction, ML-DSA-87 `KeyGen_internal` (FIPS 204, written here and
    checked against Vector 153's `pk`), the P-384 point, and
    `slh_keygen_internal`. Vector 160 is the `key_id` of each, and Vector 161
    the signature field that holds Vector 153's low-`s` signature under its
    context."""
    section("§25.44 Vector 157 ACVP SLH-DSA-SHA2-192s")
    emit_hex("vector_157.sig_ver_source_sha256", bytes.fromhex(VECTOR_157_SIG_VER_SOURCE_SHA256))
    emit_hex("vector_157.key_gen_source_sha256", bytes.fromhex(VECTOR_157_KEY_GEN_SOURCE_SHA256))
    kg = VECTOR_157_KEY_GEN_PUBLISHED
    sk_seed = published_field(
        kg, "skSeed", "e16096b6973e6c64f6792f6f69e221a218248cedb3d263db7ac440b5d09fb87a", False
    )
    sk_prf = published_field(
        kg, "skPrf", "5382308bde296392c2f0c6cd78461e13c3aa48e43dd08bb738518683f82bd2af", False
    )
    pk_seed = published_field(
        kg, "pkSeed", "8c5dcc75e6c2187e692d687d792d5572f433445b55c7b1d6fe924c4434a0f225", False
    )
    kg_pk = published_field(
        kg, "pk", "4f098a0fda9f704d863187283c0cab47899759fec0a4d5cd049abbdda9e15f47", False
    )
    assert slh_keygen_internal(sk_seed, sk_prf, pk_seed) == kg_pk, "keyGen tcId 41 differs"
    emit_hex("vector_157.key_gen.sk_seed", sk_seed)
    emit_hex("vector_157.key_gen.sk_prf", sk_prf)
    emit_hex("vector_157.key_gen.pk_seed", pk_seed)
    emit_hex("vector_157.key_gen.pk", kg_pk)
    sv = VECTOR_157_SIG_VER_PUBLISHED
    pk = published_field(
        sv, "pk", "b3dbeea4d5f3f51f7bbeb3921983c5efcd53af4fcc9b8cd264f85f3399da7a6e", False
    )
    sk = published_field(
        sv, "sk", "79eadf82ff2525bbf8526241bf81e4e498936d2f3cb3cc1f801a4cb9f85f9ece", False
    )
    addrnd = published_field(
        sv,
        "additionalRandomness",
        "a4498b9f97b255801263ddb7cd20ca37058a37672459d7c9840d179dcba8700d",
        False,
    )
    message = published_field(
        sv, "message", "9a7b7b3a5d50781b4f4768cd7ce223168f6b449b78ad6ac594db5788c3b805d1", False
    )
    context = published_field(
        sv, "context", "979fe0f9a9219a7b329199a91a9d50a9a3a2bf9cdba2b31a503b7922b39e5593", False
    )
    signature = published_field(
        sv, "signature", "183f88870b5a453eb1a82ab60955e1ae170fddc2df302b5217cc3c78f38ff066", False
    )
    assert (len(pk), len(sk), len(addrnd), len(message), len(context), len(signature)) == (
        48, 96, 24, 1, 74, 16224
    )
    assert sk[48:] == pk, "sk does not end with pk"
    assert slh_keygen_internal(sk[:24], sk[24:48], sk[48:72]) == pk, "sk does not derive pk"
    assert slh_verify(pk, message, context, signature), "the published signature fails"
    assert slh_sign(sk, message, context, addrnd) == signature, "slh_sign misses the signature"
    for name, (m, c, p, s) in {
        "message": (bytes([message[0] ^ 1]), context, pk, signature),
        "context": (message, bytes([context[0] ^ 1]) + context[1:], pk, signature),
        "public key": (message, context, bytes([pk[0] ^ 1]) + pk[1:], signature),
        "signature": (message, context, pk, signature[:-1] + bytes([signature[-1] ^ 1])),
    }.items():
        assert not slh_verify(p, m, c, s), f"a changed {name} still verifies"
    emit_hex("vector_157.sig_ver.pk", pk)
    emit_hex("vector_157.sig_ver.sk", sk)
    emit_hex("vector_157.sig_ver.additional_randomness", addrnd)
    emit_hex("vector_157.sig_ver.message", message)
    emit_hex("vector_157.sig_ver.context", context)
    emit_hex("vector_157.sig_ver.signature", signature)
    emit_hex("vector_157.sig_ver.signature_sha256", hashlib.sha256(signature).digest())

    section("§25.44 Vector 158 composite key from a seed")
    published_153 = VECTOR_153_PUBLISHED
    pk_153 = base64.b64decode(published_153["pk"], validate=True)
    sk_153 = base64.b64decode(published_153["sk"], validate=True)
    assert mldsa87_public_key(sk_153[:32]) == pk_153[:2592], "ML-DSA-87 KeyGen misses Vector 153"
    assert p384_public(int.from_bytes(sk_153[39:87], "big")) == pk_153[2592:], "P-384 misses 153"
    seed = VECTOR_158_SEED
    mldsa_seed = hkdf_sha384(seed, b"SCP-COMPOSITE-MLDSA87-SEED-V1", 32)
    p384_input = hkdf_sha384(seed, b"SCP-COMPOSITE-P384-SCALAR-V1", 56)
    d = (int.from_bytes(p384_input, "big") % (P384_N - 1)) + 1
    composite_pk = mldsa87_public_key(mldsa_seed) + p384_public(d)
    assert len(composite_pk) == 2689
    assert composite_public_from_seed(seed) == composite_pk, "the key-event fixtures' derivation"
    emit_hex("vector_158.seed", seed)
    emit_hex("vector_158.mldsa_seed", mldsa_seed)
    emit_hex("vector_158.p384_input", p384_input)
    emit_hex("vector_158.d", d.to_bytes(48, "big"))
    emit_hex("vector_158.p384_point", composite_pk[2592:])
    emit_hex("vector_158.p384_point_sha256", hashlib.sha256(composite_pk[2592:]).digest())
    emit_hex("vector_158.public_key", composite_pk)
    emit_hex("vector_158.public_key_sha256", hashlib.sha256(composite_pk).digest())

    section("§25.44 Vector 159 recovery key from a seed")
    seed = VECTOR_159_SEED
    okm = hkdf_sha384(seed, b"SCP-RECOVERY-SLHDSA192S-SEED-V1", 72)
    recovery_pk = slh_keygen_internal(okm[:24], okm[24:48], okm[48:])
    assert recovery_pk[:24] == okm[48:]
    assert recovery_public_from_seed(seed) == recovery_pk, "the key-event fixtures' derivation"
    emit_hex("vector_159.seed", seed)
    emit_hex("vector_159.sk_seed", okm[:24])
    emit_hex("vector_159.sk_prf", okm[24:48])
    emit_hex("vector_159.pk_seed", okm[48:])
    emit_hex("vector_159.public_key", recovery_pk)

    section("§25.44 Vector 160 key_id")
    for label, algorithm, public_key in [
        ("composite", KEY_ALGORITHM_COMPOSITE, composite_pk),
        ("recovery", KEY_ALGORITHM_SLH_DSA, recovery_pk),
    ]:
        preimage = b"SCP-KEY-ID-V1:" + bytes([algorithm]) + public_key
        emit_hex(f"vector_160.{label}.preimage_head", preimage[:15])
        emit(f"vector_160.{label}.preimage_len", str(len(preimage)))
        emit_hex(f"vector_160.{label}.key_id", key_id(algorithm, public_key))

    section("§25.44 Vector 161 signature field")
    with_context = base64.b64decode(published_153["sWithContext"], validate=True)
    r, s = ecdsa_der_parts(with_context[MLDSA87_SIGNATURE_LEN:])
    body = der_integer(r) + der_integer(P384_N - s)
    low = with_context[:MLDSA87_SIGNATURE_LEN] + bytes([0x30, len(body)]) + body
    assert len(low) == 4729
    field = len(low).to_bytes(2, "big") + low + bytes(4730 - len(low))
    assert len(field) == 4732
    emit_hex("vector_161.head", field[:2])
    emit_hex("vector_161.tail", field[-3:])
    emit_hex("vector_161.field_sha256", hashlib.sha256(field).digest())


# ---------------------------------------------------------------------------
# §25.8 Vector 163 — proof of absence by position
# (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of absence")
#
# A 7-leaf log of unsigned `MessageSent` events, sequences 0 to 6, each
# `prev_hash` the leaf hash before it. E1 is leaf 3 with `timestamp` + 1: its
# proof is the audit path of index 3 in the tree of 7. E2 has `sequence` 9:
# its proof is empty. E3 is leaf 3 with its `timestamp` written in the
# 9-byte 0xcf form, which is not `rmp_serde` of the `Event` it decodes to.
# ---------------------------------------------------------------------------


def absence_log_event(sequence: int, timestamp: int, prev: bytes) -> bytes:
    return event_bytes(
        "MessageSent",
        KAT_ACTOR_DID,
        timestamp,
        sequence,
        f"message {sequence}".encode(),
        prev,
        b"",
    )


def emit_absence_proof() -> None:
    section("§25.8 Vector 163 — proof of absence")
    events: list[bytes] = []
    leaves: list[bytes] = []
    prev = b"\x00" * 32
    for seq in range(7):
        raw = absence_log_event(seq, 1_700_000_000 + seq, prev)
        events.append(raw)
        leaves.append(leaf_hash(raw))
        prev = leaves[-1]
    root = merkle_root(leaves)
    emit("vector_163.actor_did", KAT_ACTOR_DID)
    for seq, leaf in enumerate(leaves):
        emit_hex(f"vector_163.leaf_{seq}", leaf)
    emit_hex("vector_163.root_7", root)
    emit_hex("vector_163.leaf_3_event", events[3])

    e1 = absence_log_event(3, 1_700_000_004, leaves[2])
    path = audit_path(3, leaves)
    assert verify_inclusion_rfc9162(3, 7, leaves[3], path, root)
    assert leaf_hash(e1) != leaves[3]
    emit_hex("vector_163.e1_event", e1)
    emit_hex("vector_163.e1_leaf_hash", leaf_hash(e1))
    for k, node in enumerate(path):
        emit_hex(f"vector_163.e1_occupant_path[{k}]", node)

    e2 = absence_log_event(9, 1_700_000_009, leaves[6])
    emit_hex("vector_163.e2_event", e2)

    canonical_ts = mp_uint(1_700_000_003)
    wide_ts = b"\xcf" + (1_700_000_003).to_bytes(8, "big")
    assert events[3].count(canonical_ts) == 1
    e3 = events[3].replace(canonical_ts, wide_ts)
    assert e3 != events[3]
    emit_hex("vector_163.e3_event", e3)


def emit_governance_signatures() -> None:
    """Vector 164: one vote record, one signature field, their digests, and
    the encrypted `signatures` field that carries them
    (`07-trust-validation-and-capabilities.md` §7.3.1.1 "Signatures beside
    the block"). The record approves Vector 104's proposal under Vector 104's
    voter leaf key, with `expires_epoch` 7. Its 4,730 signature bytes, and
    the 4,730 bytes the signature field holds, are `fixture_expand` bytes:
    the field's decoder checks encodings and digests, not signatures, so
    these bytes need not be one; Vector 104 prints real composite signatures
    under fixed randomness (§25.1)."""
    section("§25.45 Vector 164 governance signatures field")
    signature = fixture_expand("governance signatures vote signature", 4730)
    field = (4730).to_bytes(2, "big") + fixture_expand(
        "governance signatures field signature", 4730
    )
    assert len(field) == 4732
    leaf_key_hash = sha256(composite_public_from_seed(VECTOR_158_SEED))
    record = mp_array(
        [
            mp_str(ID_VOTER),
            mp_uint(0),
            mp_bin(leaf_key_hash),
            mp_uint(7),
            mp_bin(signature),
        ]
    )
    assert len(record) == 1 + 58 + 1 + 34 + 1 + 3 + 4730
    vote_digest = sha256(record)
    signature_digest = sha256(field)
    plaintext = u32(1) + u32(len(record)) + record + u32(1) + field
    group_id = fixture_digest("governance signatures group id")
    epoch, sender_leaf_index = 1, 0
    aad = b"SCPV\x01" + u32(len(group_id)) + group_id + u64(epoch) + u32(sender_leaf_index)
    key = sha256(b"SCP test vector governance signatures key")
    nonce = sha256(b"SCP test vector governance signatures nonce")[:12]
    sealed = nonce + aes_gcm_encrypt(key, nonce, plaintext, aad)
    assert len(sealed) == 12 + len(plaintext) + 16
    emit("vector_164.record_len", len(record))
    emit_hex("vector_164.record_head", record[:100])
    emit_hex("vector_164.vote_digest", vote_digest)
    emit_hex("vector_164.signature_digest", signature_digest)
    emit("vector_164.plaintext_len", len(plaintext))
    emit_hex("vector_164.plaintext_sha256", sha256(plaintext))
    emit_hex("vector_164.group_id", group_id)
    emit_hex("vector_164.aad", aad)
    emit_hex("vector_164.key", key)
    emit_hex("vector_164.nonce", nonce)
    emit("vector_164.field_len", len(sealed))
    emit_hex("vector_164.field_sha256", sha256(sealed))
    emit_hex("vector_164.tag", sealed[-16:])


# ---------------------------------------------------------------------------
# Composite signing with fixed randomness, and MLKEM1024-P384 HPKE with fixed
# encapsulation randomness (`09-security-model.md` §9.5).
#
# A composite signature is hedged: ML-DSA-87 draws 32 random bytes `rnd`
# (FIPS 204 Algorithm 2), so one message under one key has many signatures.
# A vector that prints one fixes `rnd`, and the ECDSA part follows RFC 6979
# with SHA-384 as §9.5 states for a software signer, so the vector's bytes are
# the output of the hedged algorithm under that one `rnd`. A verifier accepts
# every such signature; a Rust test verifies the printed one and does not
# expect to reproduce it, because `CompositeSigningKey::sign` draws its own
# `rnd`. An HPKE vector fixes the KEM's 80 encapsulation bytes (ML-KEM-1024's
# `m`, then the ephemeral P-384 scalar input), which `encapsulate_derand`
# takes, so a Rust test reproduces its `enc` and opens its ciphertext.
#
# Every routine below is checked before it prints a byte: ML-DSA-87 signing
# by the `cryptography` package's verifier and its key generation against
# that package's, P-384 ECDSA by that package's verifier, and ML-KEM-1024
# and the hybrid KEM against draft-ietf-hpke-pq-05 A.6.1 (Vector 154), whose
# `enc`, `shared_secret` and first ciphertext they reproduce.
# ---------------------------------------------------------------------------

MLDSA_TAU, MLDSA_GAMMA1, MLDSA_OMEGA = 60, 1 << 19, 75
MLDSA_GAMMA2 = (MLDSA_Q - 1) // 32
MLDSA_BETA = MLDSA_TAU * MLDSA_ETA
COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"
COMPOSITE_LABEL = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512"
SCP_SIGNATURE_BYTES = 4732


def _mldsa_centered(x: int, m: int) -> int:
    """x mod± m: the representative in (−m/2, m/2]."""
    r = x % m
    return r - m if r > m // 2 else r


def _mldsa_decompose(r: int) -> tuple[int, int]:
    """FIPS 204 Algorithm 36 under γ2 = (q − 1)/32."""
    rp = r % MLDSA_Q
    r0 = _mldsa_centered(rp, 2 * MLDSA_GAMMA2)
    if rp - r0 == MLDSA_Q - 1:
        return 0, r0 - 1
    return (rp - r0) // (2 * MLDSA_GAMMA2), r0


def _mldsa_inf_norm(polys: list[list[int]]) -> int:
    return max(abs(_mldsa_centered(c, MLDSA_Q)) for p in polys for c in p)


def _mldsa_pointwise(a: list[int], b: list[int]) -> list[int]:
    return [x * y % MLDSA_Q for x, y in zip(a, b)]


def _mldsa_sample_in_ball(rho: bytes) -> list[int]:
    """FIPS 204 Algorithm 29 over the whole `c̃`."""
    stream = hashlib.shake_256(rho).digest(8 + 4096)
    signs = int.from_bytes(stream[:8], "little")
    c, at = [0] * 256, 8
    for i in range(256 - MLDSA_TAU, 256):
        while stream[at] > i:
            at += 1
        j = stream[at]
        at += 1
        c[i] = c[j]
        c[j] = MLDSA_Q - 1 if (signs >> (i + MLDSA_TAU - 256)) & 1 else 1
    return c


class MlDsa87Key:
    """An ML-DSA-87 key from its seed ξ (FIPS 204 Algorithm 6), with what
    Algorithm 7 signs from."""

    def __init__(self, xi: bytes) -> None:
        assert len(xi) == 32
        expanded = hashlib.shake_256(xi + bytes([MLDSA_K, MLDSA_L])).digest(128)
        self.rho, rho_prime, self.k = expanded[:32], expanded[32:96], expanded[96:]
        self.a_hat = [
            [mldsa_rej_ntt_poly(self.rho + bytes([s, r])) for s in range(MLDSA_L)]
            for r in range(MLDSA_K)
        ]
        s1 = [mldsa_rej_bounded_poly(rho_prime + r.to_bytes(2, "little")) for r in range(MLDSA_L)]
        s2 = [
            mldsa_rej_bounded_poly(rho_prime + (r + MLDSA_L).to_bytes(2, "little"))
            for r in range(MLDSA_K)
        ]
        self.s1_hat = [mldsa_ntt(p) for p in s1]
        self.s2_hat = [mldsa_ntt(p) for p in s2]
        packed, t0 = bytearray(self.rho), []
        for r in range(MLDSA_K):
            t = [
                (x + y) % MLDSA_Q
                for x, y in zip(mldsa_ntt_inv(self._row(r, self.s1_hat)), s2[r])
            ]
            # Power2Round keeps r0 in (−2^12, 2^12], as `mldsa87_public_key` does.
            low = [_mldsa_centered(x, 1 << MLDSA_D) for x in t]
            t1 = [(x - y) >> MLDSA_D for x, y in zip(t, low)]
            t0.append([y % MLDSA_Q for y in low])
            bits = 0
            for i, c in enumerate(t1):
                bits |= c << (10 * i)
            packed += bits.to_bytes(320, "little")
        self.public = bytes(packed)
        assert self.public == mldsa87_public_key(xi), "two ML-DSA-87 key generations differ"
        self.t0_hat = [mldsa_ntt(p) for p in t0]
        self.tr = hashlib.shake_256(self.public).digest(64)

    def _row(self, r: int, vec_hat: list[list[int]]) -> list[int]:
        acc = [0] * 256
        for s in range(MLDSA_L):
            row = self.a_hat[r][s]
            col = vec_hat[s]
            for i in range(256):
                acc[i] += row[i] * col[i]
        return [x % MLDSA_Q for x in acc]

    def sign(self, message: bytes, context: bytes, rnd: bytes) -> bytes:
        """FIPS 204 ML-DSA.Sign (Algorithm 2) with `rnd` given, so Algorithm 7
        runs on M' = 0 ‖ |ctx| ‖ ctx ‖ M."""
        assert len(rnd) == 32 and len(context) <= 255
        m_prime = bytes([0, len(context)]) + context + message
        mu = hashlib.shake_256(self.tr + m_prime).digest(64)
        rho2 = hashlib.shake_256(self.k + rnd + mu).digest(64)
        kappa = 0
        while True:
            y = []
            for r in range(MLDSA_L):
                v = hashlib.shake_256(rho2 + (kappa + r).to_bytes(2, "little")).digest(640)
                bits = int.from_bytes(v, "little")
                y.append(
                    [(MLDSA_GAMMA1 - ((bits >> (20 * i)) & 0xFFFFF)) % MLDSA_Q for i in range(256)]
                )
            kappa += MLDSA_L
            y_hat = [mldsa_ntt(p) for p in y]
            w = [mldsa_ntt_inv(self._row(r, y_hat)) for r in range(MLDSA_K)]
            w1_bits, w1_len = 0, 0
            for poly in w:
                for c in poly:
                    w1_bits |= _mldsa_decompose(c)[0] << w1_len
                    w1_len += 4
            c_tilde = hashlib.shake_256(mu + w1_bits.to_bytes(w1_len // 8, "little")).digest(64)
            c_hat = mldsa_ntt(_mldsa_sample_in_ball(c_tilde))
            cs1 = [mldsa_ntt_inv(_mldsa_pointwise(c_hat, p)) for p in self.s1_hat]
            cs2 = [mldsa_ntt_inv(_mldsa_pointwise(c_hat, p)) for p in self.s2_hat]
            z = [[(a + b) % MLDSA_Q for a, b in zip(p, q)] for p, q in zip(y, cs1)]
            w_minus = [[(a - b) % MLDSA_Q for a, b in zip(p, q)] for p, q in zip(w, cs2)]
            if _mldsa_inf_norm(z) >= MLDSA_GAMMA1 - MLDSA_BETA:
                continue
            if max(abs(_mldsa_decompose(c)[1]) for p in w_minus for c in p) >= MLDSA_GAMMA2 - MLDSA_BETA:
                continue
            ct0 = [mldsa_ntt_inv(_mldsa_pointwise(c_hat, p)) for p in self.t0_hat]
            if _mldsa_inf_norm(ct0) >= MLDSA_GAMMA2:
                continue
            # MakeHint(−ct0, w − cs2 + ct0): HighBits(w − cs2 + ct0) differs
            # from HighBits(w − cs2).
            hints = [
                [
                    int(_mldsa_decompose(wm + t)[0] != _mldsa_decompose(wm)[0])
                    for wm, t in zip(wp, tp)
                ]
                for wp, tp in zip(w_minus, ct0)
            ]
            if sum(map(sum, hints)) > MLDSA_OMEGA:
                continue
            out = bytearray(c_tilde)
            for poly in z:
                bits = 0
                for i, c in enumerate(poly):
                    bits |= (MLDSA_GAMMA1 - _mldsa_centered(c, MLDSA_Q)) << (20 * i)
                out += bits.to_bytes(640, "little")
            hint = bytearray(MLDSA_OMEGA + MLDSA_K)
            index = 0
            for i, poly in enumerate(hints):
                for j, bit in enumerate(poly):
                    if bit:
                        hint[index] = j
                        index += 1
                hint[MLDSA_OMEGA + i] = index
            out += hint
            assert len(out) == MLDSA87_SIGNATURE_LEN
            return bytes(out)


def p384_scalar_mult(k: int, point: tuple[int, int]) -> tuple[int, int]:
    result, addend = None, point
    while k:
        if k & 1:
            result = p384_add(result, addend)
        addend = p384_add(addend, addend)
        k >>= 1
    assert result is not None
    return result


def p384_decode(encoded: bytes) -> tuple[int, int]:
    assert len(encoded) == 97 and encoded[0] == 0x04
    x, y = int.from_bytes(encoded[1:49], "big"), int.from_bytes(encoded[49:], "big")
    assert (y * y - (x * x * x - 3 * x + P384_B)) % P384_P == 0
    return x, y


def p384_ecdsa_sign_rfc6979(d: int, digest: bytes) -> bytes:
    """ECDSA on P-384 over a SHA-384 digest, nonce by RFC 6979 §3.2 with
    HMAC-SHA384, returned as the strict low-`s` DER (§9.5)."""
    assert len(digest) == 48 and 0 < d < P384_N
    h = int.from_bytes(digest, "big")
    x_octets = d.to_bytes(48, "big")
    h_octets = (h % P384_N).to_bytes(48, "big")
    v, key = b"\x01" * 48, b"\x00" * 48
    key = hmac.new(key, v + b"\x00" + x_octets + h_octets, hashlib.sha384).digest()
    v = hmac.new(key, v, hashlib.sha384).digest()
    key = hmac.new(key, v + b"\x01" + x_octets + h_octets, hashlib.sha384).digest()
    v = hmac.new(key, v, hashlib.sha384).digest()
    while True:
        v = hmac.new(key, v, hashlib.sha384).digest()
        k = int.from_bytes(v, "big")
        if 0 < k < P384_N:
            r = p384_scalar_mult(k, (P384_GX, P384_GY))[0] % P384_N
            s = pow(k, -1, P384_N) * (h + r * d) % P384_N
            if r and s:
                break
        key = hmac.new(key, v + b"\x00", hashlib.sha384).digest()
        v = hmac.new(key, v, hashlib.sha384).digest()
    if s > P384_N // 2:
        s = P384_N - s
    body = der_integer(r) + der_integer(s)
    return bytes([0x30, len(body)]) + body


class CompositeKey:
    """A composite signing key from its 32-byte seed (§9.5 "Keys from seeds",
    Vector 158)."""

    def __init__(self, seed: bytes) -> None:
        assert len(seed) == 32 and seed != ZERO32
        self.seed = seed
        self.mldsa = MlDsa87Key(hkdf_sha384(seed, b"SCP-COMPOSITE-MLDSA87-SEED-V1", 32))
        p384_input = hkdf_sha384(seed, b"SCP-COMPOSITE-P384-SCALAR-V1", 56)
        self.d = (int.from_bytes(p384_input, "big") % (P384_N - 1)) + 1
        self.public = self.mldsa.public + p384_public(self.d)
        assert self.public == composite_public_from_seed(seed)
        self.key_id = key_id(KEY_ALGORITHM_COMPOSITE, self.public)

    def sign(self, message: bytes, context: bytes, rnd: bytes) -> bytes:
        """The RFC 10073 signature of `message` under `context` (§9.5), its
        ML-DSA-87 part hedged with `rnd`."""
        m_prime = (
            COMPOSITE_PREFIX
            + COMPOSITE_LABEL
            + bytes([len(context)])
            + context
            + hashlib.sha512(message).digest()
        )
        mldsa = self.mldsa.sign(m_prime, COMPOSITE_LABEL, rnd)
        der = p384_ecdsa_sign_rfc6979(self.d, hashlib.sha384(m_prime).digest())
        signature = mldsa + der
        _cross_check_composite(self.public, m_prime, signature)
        return signature

    def sign_field(self, message: bytes, context: bytes, rnd: bytes) -> bytes:
        """`sign`, as the 4,732-byte signature field: `BE16(len) ‖ signature ‖
        zero bytes` (§9.5 "The signature field")."""
        return signature_field(self.sign(message, context, rnd))


def signature_field(signature: bytes) -> bytes:
    assert len(signature) <= SCP_SIGNATURE_BYTES - 2
    field = len(signature).to_bytes(2, "big") + signature
    return field + bytes(SCP_SIGNATURE_BYTES - len(field))


def composite_rnd(label: str) -> bytes:
    """The fixed ML-DSA-87 `rnd` of the signature `label` names:
    SHA-256("SCP test vector rnd <label>")."""
    return sha256(b"SCP test vector rnd " + label.encode())


_COMPOSITE_KEYS: dict[bytes, CompositeKey] = {}


def composite_signing_key(seed: bytes) -> CompositeKey:
    """The composite key of `seed`, built once per run."""
    if seed not in _COMPOSITE_KEYS:
        _COMPOSITE_KEYS[seed] = CompositeKey(seed)
    return _COMPOSITE_KEYS[seed]


def _cross_check_composite(public: bytes, m_prime: bytes, signature: bytes) -> None:
    """Both parts verify under the `cryptography` package, which shares no
    code with this script."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa

    mldsa.MLDSA87PublicKey.from_public_bytes(public[:2592]).verify(
        signature[:MLDSA87_SIGNATURE_LEN], m_prime, COMPOSITE_LABEL
    )
    point = p384_decode(public[2592:])
    ec.EllipticCurvePublicNumbers(point[0], point[1], ec.SECP384R1()).public_key().verify(
        signature[MLDSA87_SIGNATURE_LEN:], m_prime, ec.ECDSA(hashes.SHA384())
    )


# ---------------------------------------------------------------- ML-KEM-1024 (FIPS 203)
MLKEM_Q, MLKEM_K, MLKEM_DU, MLKEM_DV = 3329, 4, 11, 5
MLKEM_ZETAS = [pow(17, int(f"{i:07b}"[::-1], 2), MLKEM_Q) for i in range(128)]
MLKEM_GAMMAS = [pow(17, 2 * int(f"{i:07b}"[::-1], 2) + 1, MLKEM_Q) for i in range(128)]


def _mlkem_ntt(f: list[int]) -> list[int]:
    a, i, length = list(f), 1, 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            z = MLKEM_ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = z * a[j + length] % MLKEM_Q
                a[j + length] = (a[j] - t) % MLKEM_Q
                a[j] = (a[j] + t) % MLKEM_Q
        length //= 2
    return a


def _mlkem_ntt_inv(f: list[int]) -> list[int]:
    a, i, length = list(f), 127, 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            z = MLKEM_ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % MLKEM_Q
                a[j + length] = z * (a[j + length] - t) % MLKEM_Q
        length *= 2
    return [x * 3303 % MLKEM_Q for x in a]


def _mlkem_mul(f: list[int], g: list[int]) -> list[int]:
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * MLKEM_GAMMAS[i]) % MLKEM_Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % MLKEM_Q
    return h


def _mlkem_add(f: list[int], g: list[int]) -> list[int]:
    return [(x + y) % MLKEM_Q for x, y in zip(f, g)]


def _mlkem_sample_ntt(seed: bytes) -> list[int]:
    stream = hashlib.shake_128(seed).digest(1344)
    out, at = [], 0
    while len(out) < 256:
        if at + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(2 * len(stream))
        d1 = stream[at] | ((stream[at + 1] & 0x0F) << 8)
        d2 = (stream[at + 1] >> 4) | (stream[at + 2] << 4)
        at += 3
        for d in (d1, d2):
            if d < MLKEM_Q and len(out) < 256:
                out.append(d)
    return out


def _mlkem_cbd2(seed: bytes, nonce: int) -> list[int]:
    bits = int.from_bytes(hashlib.shake_256(seed + bytes([nonce])).digest(128), "little")
    out = []
    for i in range(256):
        x = ((bits >> (4 * i)) & 1) + ((bits >> (4 * i + 1)) & 1)
        y = ((bits >> (4 * i + 2)) & 1) + ((bits >> (4 * i + 3)) & 1)
        out.append((x - y) % MLKEM_Q)
    return out


def _mlkem_encode(poly: list[int], d: int) -> bytes:
    bits = 0
    for i, c in enumerate(poly):
        bits |= c << (d * i)
    return bits.to_bytes(32 * d, "little")


def _mlkem_decode(data: bytes, d: int) -> list[int]:
    bits, mask = int.from_bytes(data, "little"), (1 << d) - 1
    return [(bits >> (d * i)) & mask for i in range(256)]


def _mlkem_compress(x: int, d: int) -> int:
    return ((x << d) + MLKEM_Q // 2) // MLKEM_Q % (1 << d)


def _mlkem_decompress(y: int, d: int) -> int:
    return (y * MLKEM_Q + (1 << (d - 1))) >> d


def _mlkem_matrix(rho: bytes) -> list[list[list[int]]]:
    """Â[i][j] = SampleNTT(ρ ‖ j ‖ i)."""
    return [[_mlkem_sample_ntt(rho + bytes([j, i])) for j in range(MLKEM_K)] for i in range(MLKEM_K)]


def mlkem1024_keygen(d: bytes, z: bytes) -> tuple[bytes, list[list[int]]]:
    """ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16): the encapsulation key
    and ŝ, the decryption key's vector."""
    g = hashlib.sha3_512(d + bytes([MLKEM_K])).digest()
    rho, sigma = g[:32], g[32:]
    a_hat = _mlkem_matrix(rho)
    s_hat = [_mlkem_ntt(_mlkem_cbd2(sigma, n)) for n in range(MLKEM_K)]
    e_hat = [_mlkem_ntt(_mlkem_cbd2(sigma, MLKEM_K + n)) for n in range(MLKEM_K)]
    ek = b""
    for i in range(MLKEM_K):
        acc = e_hat[i]
        for j in range(MLKEM_K):
            acc = _mlkem_add(acc, _mlkem_mul(a_hat[i][j], s_hat[j]))
        ek += _mlkem_encode(acc, 12)
    ek += rho
    assert len(ek) == 1568 and len(z) == 32
    return ek, s_hat


def mlkem1024_encaps(ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.Encaps_internal (FIPS 203 Algorithm 17): (K, c)."""
    assert len(ek) == 1568 and len(m) == 32
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    shared, r = g[:32], g[32:]
    t_hat = [_mlkem_decode(ek[384 * i : 384 * (i + 1)], 12) for i in range(MLKEM_K)]
    assert all(_mlkem_encode(t, 12) == ek[384 * i : 384 * (i + 1)] for i, t in enumerate(t_hat))
    a_hat = _mlkem_matrix(ek[1536:])
    y_hat = [_mlkem_ntt(_mlkem_cbd2(r, n)) for n in range(MLKEM_K)]
    e1 = [_mlkem_cbd2(r, MLKEM_K + n) for n in range(MLKEM_K)]
    e2 = _mlkem_cbd2(r, 2 * MLKEM_K)
    c = b""
    for i in range(MLKEM_K):
        acc = [0] * 256
        for j in range(MLKEM_K):
            acc = _mlkem_add(acc, _mlkem_mul(a_hat[j][i], y_hat[j]))
        u = _mlkem_add(_mlkem_ntt_inv(acc), e1[i])
        c += _mlkem_encode([_mlkem_compress(x, MLKEM_DU) for x in u], MLKEM_DU)
    acc = [0] * 256
    for j in range(MLKEM_K):
        acc = _mlkem_add(acc, _mlkem_mul(t_hat[j], y_hat[j]))
    mu = [_mlkem_decompress(b, 1) for b in _mlkem_decode(m, 1)]
    v = _mlkem_add(_mlkem_add(_mlkem_ntt_inv(acc), e2), mu)
    c += _mlkem_encode([_mlkem_compress(x, MLKEM_DV) for x in v], MLKEM_DV)
    assert len(c) == 1568
    return shared, c


class HybridKemKey:
    """An MLKEM1024-P384 key from its 32-byte seed (draft-irtf-cfrg-hybrid-kems
    §5.1.1, concrete-04 §3.1.1): SHAKE256(seed, 112) gives `d ‖ z`, then the
    P-384 scalar, read big-endian."""

    def __init__(self, seed: bytes) -> None:
        assert len(seed) == 32
        expanded = hashlib.shake_256(seed).digest(112)
        self.seed = seed
        self.d = int.from_bytes(expanded[64:], "big")
        assert 0 < self.d < P384_N, "the seed names no P-384 scalar"
        self.ek, _ = mlkem1024_keygen(expanded[:32], expanded[32:64])
        self.point = p384_public(self.d)
        self.public = self.ek + self.point
        assert len(self.public) == HPKE_PUBLIC_KEY_LEN
        from cryptography.hazmat.primitives.asymmetric import mlkem

        self._cryptography = mlkem.MLKEM1024PrivateKey.from_seed_bytes(expanded[:64])
        assert self._cryptography.public_key().public_bytes_raw() == self.ek, (
            "the cryptography package derived a different ML-KEM-1024 key"
        )

    def decapsulate(self, enc: bytes) -> bytes:
        """Decap through the `cryptography` package's ML-KEM-1024, which shares
        no code with `mlkem1024_encaps`."""
        ss_pq = self._cryptography.decapsulate(enc[:1568])
        ephemeral = p384_decode(enc[1568:])
        ss_t = p384_scalar_mult(self.d, ephemeral)[0].to_bytes(48, "big")
        return hybrid_combine(ss_pq, ss_t, enc[1568:], self.point)


def hybrid_key_from_ikm(ikm: bytes) -> HybridKemKey:
    """HPKE `DeriveKeyPair(ikm)` for KEM `0x0051`: the seed is
    `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)`
    (draft-ietf-hpke-pq-05 §4), the derivation `test_kel::wrap_key` runs."""
    assert len(ikm) >= 32
    suffix = b"HPKE-v1KEM" + u16(0x0051) + u16(13) + b"DeriveKeyPair" + u16(32)
    return HybridKemKey(hashlib.shake_256(ikm + suffix).digest(32))


def composite_reference_key(index: int) -> CompositeKey:
    """§25.2's reference (1), secondary (2) or tertiary (3) composite key,
    from that fixture's seed under §9.5 "Keys from seeds"."""
    return composite_signing_key({1: REF_SEED_1, 2: REF_SEED_2, 3: REF_SEED_3}[index])


def hybrid_combine(ss_pq: bytes, ss_t: bytes, ct_t: bytes, ek_t: bytes) -> bytes:
    """`SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")` (concrete-04
    §4.3)."""
    return hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + b"MLKEM1024-P384").digest()


def hybrid_encaps(public: bytes, randomness: bytes) -> tuple[bytes, bytes]:
    """`Encap` with its 80 bytes given: ML-KEM-1024's `m`, then the ephemeral
    P-384 `RandomScalar` input (concrete-04 Appendix A). Returns (enc, shared)."""
    assert len(public) == HPKE_PUBLIC_KEY_LEN and len(randomness) == 80
    ss_pq, ct = mlkem1024_encaps(public[:1568], randomness[:32])
    e = int.from_bytes(randomness[32:], "big")
    assert 0 < e < P384_N
    ephemeral = p384_public(e)
    ss_t = p384_scalar_mult(e, p384_decode(public[1568:]))[0].to_bytes(48, "big")
    return ct + ephemeral, hybrid_combine(ss_pq, ss_t, ephemeral, public[1568:])


HPKE_PQ_SUITE = b"HPKE" + u16(0x0051) + u16(0x0002) + u16(0x0002)


def hpke_pq_key_schedule(shared: bytes, info: bytes) -> tuple[bytes, bytes]:
    """RFC 9180 `KeySchedule` in Base mode under HKDF-SHA384 and AES-256-GCM:
    (key, base_nonce)."""

    def extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
        return hkdf_sha384_extract(salt, b"HPKE-v1" + HPKE_PQ_SUITE + label + ikm)

    def expand(prk: bytes, label: bytes, ctx: bytes, length: int) -> bytes:
        return hkdf_sha384_expand(
            prk, u16(length) + b"HPKE-v1" + HPKE_PQ_SUITE + label + ctx, length
        )

    context = b"\x00" + extract(b"", b"psk_id_hash", b"") + extract(b"", b"info_hash", info)
    secret = extract(shared, b"secret", b"")
    return expand(secret, b"key", context, 32), expand(secret, b"base_nonce", context, 12)


def hpke_pq_seal(
    recipient: bytes, randomness: bytes, info: bytes, aad: bytes, pt: bytes
) -> tuple[bytes, bytes]:
    """Single-shot Base-mode HPKE seal to an MLKEM1024-P384 key with fixed
    encapsulation randomness: (enc, ct ‖ tag)."""
    enc, shared = hybrid_encaps(recipient, randomness)
    key, nonce = hpke_pq_key_schedule(shared, info)
    return enc, aes_gcm_encrypt(key, nonce, pt, aad)


def hpke_pq_open(
    recipient: HybridKemKey, enc: bytes, info: bytes, aad: bytes, ct: bytes
) -> bytes:
    key, nonce = hpke_pq_key_schedule(recipient.decapsulate(enc), info)
    opened = aes_gcm_decrypt(key, nonce, ct, aad)
    assert opened is not None, "the seal does not open"
    return opened


def hpke_randomness(label: str) -> bytes:
    """The 80 fixed encapsulation bytes of the seal `label` names: the 32-byte
    `m` SHA-256("SCP test vector kem m <label>") and the 48-byte scalar input
    SHA-384("SCP test vector kem e <label>")."""
    m = sha256(b"SCP test vector kem m " + label.encode())
    e = hashlib.sha384(b"SCP test vector kem e " + label.encode()).digest()
    assert 0 < int.from_bytes(e, "big") < P384_N
    return m + e


def check_post_quantum_primitives() -> None:
    """Gates the routines above on published bytes before any vector uses
    them: the hybrid KEM against draft-ietf-hpke-pq-05 A.6.1 (Vector 154),
    ML-DSA-87 signing and P-384 ECDSA through `_cross_check_composite`."""
    published = {name: bytes.fromhex(value) for name, value in VECTOR_154_PUBLISHED.items()}
    recipient = HybridKemKey(published["skRm"])
    assert recipient.public == published["pkRm"], "MLKEM1024-P384 key from skRm differs"
    assert len(published["ikmE"]) == 80
    enc, shared = hybrid_encaps(recipient.public, published["ikmE"])
    assert enc == published["enc"], "hybrid Encap(ikmE) differs from the published enc"
    assert shared == published["shared_secret"], "hybrid Encap shared secret differs"
    assert recipient.decapsulate(enc) == shared, "hybrid Decap differs from Encap"
    _, sealed = hpke_pq_seal(
        recipient.public,
        published["ikmE"],
        published["info"],
        published["encryptions[0].aad"],
        published["encryptions[0].pt"],
    )
    assert sealed == published["encryptions[0].ct"], "HPKE seal differs from encryption 0"
    key = composite_signing_key(VECTOR_158_SEED)
    key.sign(b"SCP test vector composite self-test", CONTEXT_ACTIVE, composite_rnd("self-test"))


# The composite signature fields the vectors print, by vector label. A field
# is 4,732 bytes, so spec 25 prints each one's length, P-384 part and SHA-256,
# and the full fields live in one fixture file, which a Rust test reads and
# verifies. `--write-fixtures` writes it; every run prints its SHA-256, which
# spec 25 prints and `check-test-vectors-p256.py` compares with the file.
SIGNATURE_FIXTURE = "tests/conformance/vectors/composite_signatures.json"
_SIGNATURE_FIELDS: dict[str, bytes] = {}


def emit_composite_signature(
    label: str, key: CompositeKey, message: bytes, context: bytes
) -> bytes:
    """Signs `message` under `context` with `key`, `rnd` fixed by `label`,
    emits the signature's length, its P-384 DER and its field's SHA-256, and
    records the field for the fixture. Returns the 4,732-byte field."""
    assert label not in _SIGNATURE_FIELDS, f"{label}: two signatures under one label"
    signature = key.sign(message, context, composite_rnd(label))
    field = signature_field(signature)
    _SIGNATURE_FIELDS[label] = field
    emit(f"{label}.signature_len", len(signature))
    emit_hex(f"{label}.signature_der", signature[MLDSA87_SIGNATURE_LEN:])
    emit_hex(f"{label}.signature_field_sha256", sha256(field))
    return field


def signature_fixture_bytes() -> bytes:
    """The fixture file's bytes: JSON with sorted keys, two-space indents and
    a final newline, each field as lowercase hex."""
    body = {
        "generator": "scripts/gen-test-vectors-p256.py",
        "signatures": {label: hexs(field) for label, field in _SIGNATURE_FIELDS.items()},
    }
    return (json.dumps(body, indent=2, sort_keys=True) + "\n").encode()


def emit_signature_fixture(write: bool) -> None:
    section("§25.1 Composite signature fixture")
    raw = signature_fixture_bytes()
    emit("composite_signatures.path", SIGNATURE_FIXTURE)
    emit("composite_signatures.count", len(_SIGNATURE_FIELDS))
    emit_hex("composite_signatures.sha256", sha256(raw))
    if write:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", SIGNATURE_FIXTURE)
        with open(path, "wb") as out:
            out.write(raw)


def main() -> int:
    self_test()
    check_post_quantum_primitives()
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
    v41 = emit_key_events()
    emit_commitment_and_service_record(v41)
    branches = emit_reveal_ranking_and_text_form(v41)
    emit_webpush()
    emit_challenge_vectors()
    emit_participation_seed()
    emit_push_signing_bytes()
    key_positions = emit_key_positions(branches)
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
    emit_recovery_and_seed_vectors()
    emit_absence_proof()
    emit_governance_signatures()
    emit_signature_fixture("--write-fixtures" in sys.argv[1:])
    print("\n".join(_LINES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
