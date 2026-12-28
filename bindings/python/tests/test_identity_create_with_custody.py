"""Integration test for ``SCP.identity_create_with_custody`` (ADR-006).

Exercises the caller-provided :class:`~scp_sdk.scp.KeyCustodyProvider` path
end-to-end: a Python custody object generates a real Ed25519 keypair, the
bridge drives ``DidDht::create`` against it (signing the DID document via the
provider's ``sign`` callback), and the resulting :class:`Identity` carries a
``did:dht:`` value plus the provider-derived verifying key.

The provider's Ed25519 keys come from a compact pure-Python RFC 8032
implementation, and its ``hpke-p256`` keys (the identity wrapping key) from
``cryptography``'s ``SECP256R1`` ECDH, a test dependency. The numbers are real
keys: ``DidDht::create`` self-certifies the document, so a fake signature
would fail document validation. This proves the full delegation contract
(generate → public_key → sign), not just argument plumbing.

Requires the native extension built with ``testing``::

    maturin develop --release --features testing
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Literal

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from scp_sdk import (
    CustodyKeyRole,
    CustodyKeyType,
    CustodyPublicKey,
    CustodyType,
    mlkem1024p384_decapsulate,
    mlkem1024p384_public_key,
    p256_software_pseudonym_point,
)
from scp_sdk.errors import KeyNotFoundError, ScpError, ValidationError
from scp_sdk.outlets import OutletRegistrationPolicy
from tests.conftest import open_sqlite_scp


@pytest.fixture
def scp(sqlite_scp):  # type: ignore[no-untyped-def]
    """This module's instance persists: callback custody refuses storage that
    does not persist (spec section 17.3)."""
    return sqlite_scp


# ---------------------------------------------------------------------------
# Minimal pure-Python Ed25519 (RFC 8032) — stdlib only.
# Reference implementation (SUPERCOP-derived). Used solely to back the test
# custody provider with real keys; not exercised by production code.
# ---------------------------------------------------------------------------

_q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _q - 2, _q)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _h(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _inv(x: int) -> int:
    return pow(x, _q - 2, _q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * _inv(5)) % _q
_Bx = _xrecover(_By)
_B = (_Bx % _q, _By % _q)


def _edwards(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p
    x2, y2 = q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + _d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - _d * x1 * x2 * y1 * y2)
    return (x3 % _q, y3 % _q)


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    if e == 0:
        return (0, 1)
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q


def _encodeint(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encodepoint(p: tuple[int, int]) -> bytes:
    x, y = p
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def ed25519_publickey(sk: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key from a 32-byte seed."""
    h = _h(sk)
    a = 2**254 + sum(2**i * _bit(h, i) for i in range(3, 254))
    return _encodepoint(_scalarmult(_B, a))


def ed25519_sign(sk: bytes, msg: bytes) -> bytes:
    """Produce a 64-byte Ed25519 signature over ``msg`` with seed ``sk``."""
    h = _h(sk)
    a = 2**254 + sum(2**i * _bit(h, i) for i in range(3, 254))
    pub = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(_h(h[32:64] + msg), "little") % _L
    big_r = _scalarmult(_B, r)
    s = (r + int.from_bytes(_h(_encodepoint(big_r) + pub + msg), "little") * a) % _L
    return _encodepoint(big_r) + _encodeint(s)


# ---------------------------------------------------------------------------
# Test custody provider
# ---------------------------------------------------------------------------


# RFC 5903 §8.1, the ECDH vector ``scp_crypto::p256::testing`` pins as
# ``ECDH_VECTOR_*``: the initiator scalar, both public points, and the shared
# x-coordinate.
ECDH_VECTOR_SCALAR_I = "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433"
ECDH_VECTOR_PUBLIC_I = (
    "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180"
    "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3"
)
ECDH_VECTOR_PUBLIC_R = (
    "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
    "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab"
)
ECDH_VECTOR_SHARED_X = "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de"


def _uncompressed(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def _p256_agree(private: ec.EllipticCurvePrivateKey, peer_public: bytes) -> bytes:
    """The 32-byte x-coordinate with a 65-byte uncompressed peer point."""
    peer = bytes(peer_public)
    if len(peer) != 65 or peer[0] != 0x04:
        raise ValueError(f"hpke-p256 peer must be a 65-byte uncompressed point, got {len(peer)}")
    point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer)
    return private.exchange(ec.ECDH(), point)


class _FakeKeychain:
    """In-memory :class:`KeyCustodyProvider` backed by real Ed25519 and P-256 keys.

    Stands in for a platform keystore. Key ids are numeric strings; the seed
    bytes never leave this object, which only signs, agrees and derives,
    mirroring how a real keychain would behave.
    """

    def __init__(
        self,
        *,
        tuple_result: bool = False,
        fault: Literal["legacy32"] | None = None,
    ) -> None:
        # ``tuple_result`` makes both derive methods return the retired
        # ``(point, key_id)`` pair in place of the point bytes, the shape
        # mistake the bridge must name.
        self._tuple_result = tuple_result
        # ``fault="legacy32"`` makes the host return the retired 32-byte
        # Ed25519 pseudonym shape, which the bridge must reject (§9.10.4).
        self._fault = fault
        self._seeds: dict[str, bytes] = {}
        # HPKE P-256 keys (the identity wrapping key).
        self._hpke: dict[str, ec.EllipticCurvePrivateKey] = {}
        # MLKEM1024-P384 HPKE keys: the 32-byte seed, as a platform store
        # holds it (spec §17.8).
        self._kem: dict[str, bytearray] = {}
        # Every (identity key id, context) a derivation received.
        self.derive_calls: list[tuple[str, bytes]] = []
        # Key id -> the role generate_keypair minted it in.
        self._roles: dict[str, CustodyKeyRole] = {}
        self._next = 1

    def generate_keypair(self, key_type: CustodyKeyType, role: CustodyKeyRole) -> str:
        if key_type not in ("ed25519", "hpke-p256", "hpke-mlkem1024-p384"):
            raise ValueError(f"this keychain holds no {key_type} keys")
        kid = str(self._next)
        self._next += 1
        self._roles[kid] = role
        if key_type == "hpke-mlkem1024-p384":
            self._kem[kid] = bytearray(os.urandom(32))
            return kid
        if key_type == "hpke-p256":
            self._hpke[kid] = ec.generate_private_key(ec.SECP256R1())
            return kid
        # Deterministic-per-id seed keeps the test reproducible while still
        # producing a valid Ed25519 key.
        self._seeds[kid] = hashlib.sha256(b"scp-test-custody/" + kid.encode()).digest()
        return kid

    def sign(self, key_id: str, message: bytes) -> bytes:
        return ed25519_sign(self._seeds[key_id], bytes(message))

    def get_public_key(self, key_id: str) -> CustodyPublicKey:
        if key_id in self._kem:
            return CustodyPublicKey(
                key_type="hpke-mlkem1024-p384",
                public_key=mlkem1024p384_public_key(self._kem[key_id]),
                role=self._roles[key_id],
            )
        if key_id in self._hpke:
            return CustodyPublicKey(
                key_type="hpke-p256",
                public_key=_uncompressed(self._hpke[key_id].public_key()),
                role=self._roles[key_id],
            )
        if key_id not in self._seeds:
            raise KeyNotFoundError(f"unknown key id: {key_id}")
        return CustodyPublicKey(
            key_type="ed25519",
            public_key=ed25519_publickey(self._seeds[key_id]),
            role=self._roles[key_id],
        )

    def destroy_key(self, key_id: str) -> None:
        self._seeds.pop(key_id, None)
        self._hpke.pop(key_id, None)
        seed = self._kem.pop(key_id, None)
        if seed is not None:
            seed[:] = bytes(len(seed))
        self._roles.pop(key_id, None)

    def dh_agree(self, key_id: str, peer_public: bytes) -> bytes:
        if key_id in self._hpke:
            return _p256_agree(self._hpke[key_id], peer_public)
        if key_id in self._seeds:
            raise ValueError(f"key {key_id} is ed25519; it cannot agree")
        raise KeyNotFoundError(f"unknown key id: {key_id}")

    def decapsulate(self, key_id: str, enc: bytes) -> bytes:
        if key_id in self._kem:
            return mlkem1024p384_decapsulate(self._kem[key_id], bytes(enc))
        if key_id in self._seeds or key_id in self._hpke:
            raise ValueError(f"key {key_id} is not an MLKEM1024-P384 key")
        raise KeyNotFoundError(f"unknown key id: {key_id}")

    def _point(self, key_id: str, context_id: bytes, epoch: int | None = None) -> bytes:
        # The SDK's software helper derives the point from the Ed25519
        # identity seed (the native interim ikm until the identity key moves to
        # P-256, SCP-315). Nothing is stored.
        point = p256_software_pseudonym_point(self._seeds[key_id], bytes(context_id), epoch)
        if self._fault == "legacy32":
            point = point[1:]
        if self._tuple_result:
            return (point, "1")  # type: ignore[return-value]
        return point

    def derive_pseudonym(self, key_id: str, context_id: bytes) -> bytes:
        # The v1 recipe (§9.10.4.A).
        self.derive_calls.append((key_id, bytes(context_id)))
        return self._point(key_id, context_id)

    def derive_rotatable_pseudonym(
        self, key_id: str, context_id: bytes, pseudonym_epoch: int
    ) -> bytes:
        # The v2 recipe (§9.10.4.1) at the epoch. Same return shape as the v1
        # path.
        self.derive_calls.append((key_id, bytes(context_id)))
        return self._point(key_id, context_id, pseudonym_epoch)

    def custody_type(self, key_id: str) -> str:
        return "software"


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_fake_keychain_hpke_p256_agrees_symmetrically_and_matches_the_vector() -> None:
    """The keychain's hpke-p256 keys are real P-256 (RFC 5903 §8.1 vector)."""
    keychain = _FakeKeychain()
    a = keychain.generate_keypair("hpke-p256", "operational")
    b = keychain.generate_keypair("hpke-p256", "operational")
    a_pub = keychain.get_public_key(a)
    b_pub = keychain.get_public_key(b)
    assert a_pub.key_type == "hpke-p256"
    assert len(a_pub.public_key) == 65
    assert keychain.dh_agree(a, b_pub.public_key) == keychain.dh_agree(b, a_pub.public_key)

    fixed = ec.derive_private_key(int(ECDH_VECTOR_SCALAR_I, 16), ec.SECP256R1())
    assert _uncompressed(fixed.public_key()).hex() == ECDH_VECTOR_PUBLIC_I
    assert _p256_agree(fixed, bytes.fromhex(ECDH_VECTOR_PUBLIC_R)).hex() == ECDH_VECTOR_SHARED_X
    # The keychain's agreement with the vector's point is the one the
    # vector's scalar computes against the keychain's point.
    assert keychain.dh_agree(a, bytes.fromhex(ECDH_VECTOR_PUBLIC_I)) == _p256_agree(
        fixed, a_pub.public_key
    )


def test_fake_keychain_hpke_p256_refuses_bad_peers_and_ed25519_keys() -> None:
    keychain = _FakeKeychain()
    a = keychain.generate_keypair("hpke-p256", "operational")
    point = bytes.fromhex(ECDH_VECTOR_PUBLIC_I)
    off_curve = point[:64] + bytes([point[64] ^ 1])
    for bad in (point[1:33], point[1:], point + b"\x00", off_curve, bytes(65)):
        with pytest.raises(ValueError):
            keychain.dh_agree(a, bad)
    ed = keychain.generate_keypair("ed25519", "identity")
    with pytest.raises(ValueError):
        keychain.dh_agree(ed, point)


def test_fake_keychain_mlkem1024p384_generates_stores_and_decapsulates() -> None:
    """The keychain's hpke-mlkem1024-p384 key is a stored seed the SDK helpers
    run: decapsulating Vector 154's enc under that vector's seed gives its
    shared secret, a generated key's public key is 1,665 bytes, and a key of
    another type or a destroyed key refuses."""
    from tests.test_mlkem1024p384_host_helpers import ENC, SHARED_SECRET, SK_RM

    keychain = _FakeKeychain()
    kem = keychain.generate_keypair("hpke-mlkem1024-p384", "operational")
    public = keychain.get_public_key(kem)
    assert public.key_type == "hpke-mlkem1024-p384"
    assert len(public.public_key) == 1665
    keychain._kem[kem][:] = SK_RM
    assert keychain.decapsulate(kem, ENC).hex() == SHARED_SECRET
    ed = keychain.generate_keypair("ed25519", "identity")
    with pytest.raises(ValueError):
        keychain.decapsulate(ed, ENC)
    keychain.destroy_key(kem)
    with pytest.raises(KeyNotFoundError):
        keychain.decapsulate(kem, ENC)


@pytest.mark.asyncio
async def test_identity_create_with_custody_produces_did(scp) -> None:
    """A satisfying provider yields a did:dht identity with a verifying key."""
    from scp_sdk.scp import KeyCustodyProvider

    provider = _FakeKeychain()
    # The provider object structurally satisfies the runtime-checkable
    # protocol — a quick sanity guard mirroring what callers would assert.
    assert isinstance(provider, KeyCustodyProvider)

    identity = await scp.identity_create_with_custody(provider)

    assert identity.did.startswith("did:dht:"), f"unexpected DID: {identity.did}"
    # Custody is reported as the os_keystore request (spec 03 section 3.2.2).
    assert identity.custody_type is CustodyType.OS_KEYSTORE
    # The #0 verifying key is snapshotted from the provider's public key.
    # Exposed on the raw bridge handle as `verifying_key` (32 raw bytes =
    # 64 hex chars).
    verifying_key = identity._raw_handle.verifying_key
    assert verifying_key is not None
    assert len(verifying_key) == 64, "verifying_key is 32 raw bytes = 64 hex chars"
    # The provider was actually driven: at least the identity key was generated.
    assert provider._seeds, "provider.generate_keypair was never called"


@pytest.mark.asyncio
async def test_identity_create_with_custody_rejects_incomplete_provider(scp) -> None:
    """A provider missing required methods is rejected before any crypto work.

    The bridge refuses it up-front with ``SCP-VALID-7005``, which reaches the
    caller as the exported ``ValidationError`` with the actionable message.
    """

    class Incomplete:
        def sign(self, key_id: str, message: bytes) -> bytes:
            return b""

    with pytest.raises(ValidationError, match="missing the required method"):
        await scp.identity_create_with_custody(Incomplete())


_ENCRYPTED_PARAMS = {
    "governance": {"model": "single_admin"},
    "epoch_retention": 8,
    "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
    "ceiling": ["messages:read"],
    "memory_scope": "ephemeral",
}


@pytest.mark.asyncio
async def test_point_provider_derives_in_context_create(scp) -> None:
    """An encrypted ``context_create`` succeeds with a provider returning the
    pseudonym point, and it drives that provider to derive one."""
    provider = _FakeKeychain()
    identity = await scp.identity_create_with_custody(provider)
    before = len(provider.derive_calls)
    ctx = await scp.context_create(identity.did, _ENCRYPTED_PARAMS)

    assert ctx.context_id
    assert len(provider.derive_calls) > before, "context_create never derived a pseudonym"


@pytest.mark.asyncio
async def test_32_byte_host_pseudonym_fails_context_create_with_ident_1055(scp) -> None:
    """§9.10.4: the bridge fails closed with ``SCP-IDENT-1055`` on host
    pseudonym bytes that are not a compressed P-256 point, such as the retired
    32-byte Ed25519 key."""
    provider = _FakeKeychain(fault="legacy32")
    identity = await scp.identity_create_with_custody(provider)
    with pytest.raises(ScpError, match="got 32 bytes") as excinfo:
        await scp.context_create(identity.did, _ENCRYPTED_PARAMS)
    assert str(excinfo.value).startswith("[SCP-IDENT-1055]"), excinfo.value


@pytest.mark.asyncio
async def test_tuple_pseudonym_result_fails_naming_the_expected_shape(scp) -> None:
    """A provider whose derive returns the retired ``(point, key_id)`` pair
    fails, and the error text names the expected bytes."""
    provider = _FakeKeychain(tuple_result=True)
    identity = await scp.identity_create_with_custody(provider)

    expected = r"expected bytes: the 33-byte compressed P-256 pseudonym point"
    with pytest.raises(ScpError, match=expected) as excinfo:
        await scp.context_create(identity.did, _ENCRYPTED_PARAMS)
    assert str(excinfo.value).startswith("[SCP-CRYPTO-4060]"), excinfo.value


@pytest.mark.asyncio
async def test_coroutine_derive_fails_with_custody_error(scp) -> None:
    """A provider whose derive is an ``async def`` returns a coroutine, which is
    the wrong type: the operation fails with ``SCP-CRYPTO-4060``, not
    ``SCP-IDENT-1055``."""

    class _AsyncDerive(_FakeKeychain):
        async def derive_pseudonym(  # type: ignore[override]
            self, key_id: str, context_id: bytes
        ) -> bytes:
            return super().derive_pseudonym(key_id, context_id)

    provider = _AsyncDerive()
    identity = await scp.identity_create_with_custody(provider)
    with pytest.raises(ScpError, match="coroutine") as excinfo:
        await scp.context_create(identity.did, _ENCRYPTED_PARAMS)
    assert str(excinfo.value).startswith("[SCP-CRYPTO-4060]"), excinfo.value


@pytest.mark.asyncio
async def test_host_reporting_the_retired_x25519_key_type_fails_with_4060(scp) -> None:
    """A host whose ``get_public_key`` reports the retired ``"x25519"`` key
    type fails the operation with the custody error ``SCP-CRYPTO-4060``: the
    bridge parses the type name and refuses one outside the host contract."""

    class _ReportsX25519(_FakeKeychain):
        def get_public_key(self, key_id: str) -> CustodyPublicKey:
            real = super().get_public_key(key_id)
            return CustodyPublicKey(
                key_type="x25519",  # type: ignore[arg-type]
                public_key=real.public_key,
                role=real.role,
            )

    with pytest.raises(ScpError) as excinfo:
        await scp.identity_create_with_custody(_ReportsX25519())
    message = str(excinfo.value)
    assert message.startswith("[SCP-CRYPTO-4060]"), message
    assert 'unknown key type "x25519"' in message, message


def test_custody_key_type_names_the_five_types_the_bridge_parses() -> None:
    """``CustodyKeyType`` names exactly the host key types the bridge parses,
    the key-event type of spec 09 §9.7.4.1 (SCP-345) among them."""
    import typing

    assert set(typing.get_args(CustodyKeyType)) == {
        "ed25519",
        "p256",
        "hpke-p256",
        "p256-key-event",
        "hpke-mlkem1024-p384",
    }


@pytest.mark.asyncio
async def test_host_reporting_its_identity_key_as_a_key_event_key_fails_with_4060(scp) -> None:
    """A host whose ``get_public_key`` reports ``"p256-key-event"`` for the
    Ed25519 identity key it was asked to mint fails the operation with
    ``SCP-CRYPTO-4060``: the bridge parses the key-event type and refuses an
    answer whose type disagrees with the key it requested and recorded."""

    class _ReportsKeyEvent(_FakeKeychain):
        def get_public_key(self, key_id: str) -> CustodyPublicKey:
            real = super().get_public_key(key_id)
            if real.key_type != "ed25519":
                return real
            return CustodyPublicKey(
                key_type="p256-key-event", public_key=real.public_key, role=real.role
            )

    with pytest.raises(ScpError) as excinfo:
        await scp.identity_create_with_custody(_ReportsKeyEvent())
    message = str(excinfo.value)
    assert message.startswith("[SCP-CRYPTO-4060]"), message
    assert "unknown key type" not in message, message


@pytest.mark.asyncio
async def test_key_not_found_error_from_the_host_reaches_the_caller_as_4006(scp) -> None:
    """A host that raises :class:`KeyNotFoundError` for a key id it does not
    hold fails the operation with key-not-found ``SCP-CRYPTO-4006``, not the
    custody error ``SCP-CRYPTO-4060``: the bridge reads the class's code."""

    class _ForgetsEveryKey(_FakeKeychain):
        def get_public_key(self, key_id: str) -> CustodyPublicKey:
            raise KeyNotFoundError(f"unseen key id: {key_id}")

    with pytest.raises(ScpError) as excinfo:
        await scp.identity_create_with_custody(_ForgetsEveryKey())
    assert str(excinfo.value).startswith("[SCP-CRYPTO-4006]"), excinfo.value


# ---------------------------------------------------------------------------
# identity_load_with_custody (spec section 17.3, SCP-345 decision D1)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_new_instance_loads_the_identity_and_signs_with_its_earlier_key(
    tmp_path,  # type: ignore[no-untyped-def]
) -> None:
    """The identity's custody entry carries its namespace, so a new instance
    over the same directory reaches the keys the earlier one minted."""

    class _CountingKeychain(_FakeKeychain):
        def __init__(self) -> None:
            super().__init__()
            self.sign_calls = 0

        def sign(self, key_id: str, message: bytes) -> bytes:
            self.sign_calls += 1
            return super().sign(key_id, message)

    provider = _CountingKeychain()
    first = open_sqlite_scp(tmp_path)
    try:
        did = (await first.identity_create_with_custody(provider)).did
    finally:
        first.__exit__(None, None, None)

    second = open_sqlite_scp(tmp_path)
    try:
        with pytest.raises(ScpError) as plain:
            await second.identity_load(did)
        assert "SCP-IDENT-1003" in str(plain.value), plain.value

        loaded = await second.identity_load_with_custody(did, provider)
        assert loaded.did == did
        assert loaded.custody_type is CustodyType.OS_KEYSTORE

        # The identity key was minted by the first instance; its record lives
        # under the stored namespace, so the loaded adapter resolves it, and
        # the proposal signs through `provider`.
        ctx = await second.context_create(
            did,
            {
                "ceiling": ["governance:propose", "member:ban", "messages:read", "messages:write"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
            },
        )
        signs_before = provider.sign_calls
        response = await second.governance_propose(
            ctx,
            did,
            json.dumps({"SuspendCapability": {"did": did, "capabilities": ["MessagesWrite"]}}),
        )
        status = json.loads(response) if isinstance(response, str) else dict(response)
        assert status["status"] == "Approved", status
        assert provider.sign_calls > signs_before

        with pytest.raises(ScpError) as again:
            await second.identity_load_with_custody(did, provider)
        assert "SCP-IDENT-1008" in str(again.value), again.value
    finally:
        second.__exit__(None, None, None)


@pytest.mark.asyncio
async def test_a_reload_after_rotation_and_an_agent_key_carries_the_changed_keys(
    tmp_path,  # type: ignore[no-untyped-def]
) -> None:
    """Every operation that changes a callback custody identity rewrites its
    stored entry (spec section 17.3). A new instance loads the identity with
    the document a rotation alone published, and, after an agent key's
    addition to the loaded identity, a third instance loads that agent key
    and its document, never the ones an earlier write stored."""
    provider = _FakeKeychain()
    first = open_sqlite_scp(tmp_path)
    try:
        created = await first.identity_create_with_custody(provider)
        created_document = await first.identity_resolve(created.did)
        rotated = await first.identity_rotate_key(created)
        rotated_document = await first.identity_resolve(rotated.did)
        assert rotated_document != created_document
        did = rotated.did
        del created, rotated
    finally:
        first.__exit__(None, None, None)

    second = open_sqlite_scp(tmp_path)
    try:
        loaded = await second.identity_load_with_custody(did, provider)
        assert await second.identity_resolve(did) == rotated_document
        changed = await second.identity_add_agent_key(loaded)
        assert changed._raw_handle.has_agent_key
        agent_key = changed._raw_handle.get_agent_public_key()
        changed_document = await second.identity_resolve(did)
        assert changed_document != rotated_document
        del loaded, changed
    finally:
        second.__exit__(None, None, None)

    third = open_sqlite_scp(tmp_path)
    try:
        reloaded = await third.identity_load_with_custody(did, provider)
        assert reloaded._raw_handle.has_agent_key
        assert reloaded._raw_handle.get_agent_public_key() == agent_key
        assert await third.identity_resolve(did) == changed_document
    finally:
        third.__exit__(None, None, None)


@pytest.mark.asyncio
async def test_in_memory_storage_refuses_a_callback_custody_create_and_load_with_storage_8000(
    in_memory_scp,  # type: ignore[no-untyped-def]
) -> None:
    provider = _FakeKeychain()
    with pytest.raises(ScpError) as created:
        await in_memory_scp.identity_create_with_custody(provider)
    assert "SCP-STORAGE-8000" in str(created.value), created.value

    with pytest.raises(ScpError) as loaded:
        await in_memory_scp.identity_load_with_custody(
            "did:dht:ab3ii3ef4mbcu5rmhkbf5yctwnodzx6a65ghazmtu1ydzhfzezby", provider
        )
    assert "SCP-STORAGE-8000" in str(loaded.value), loaded.value
