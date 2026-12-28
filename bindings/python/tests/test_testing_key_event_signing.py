"""The test-harness custody signs key events through the bridge's testing export.

PQ-013: the PyO3 bridge exports, under its ``testing`` feature alone,
``testing_key_event_seed_generate``, ``TestingKeyEventSeed`` and
``testing_sign_key_event``, through which
:class:`tests.harness_custody.KeyEventHarnessCustody` signs a key event with a
seed held in Rust memory (spec 17 §17.8; spec 09 §9.5, §9.5.1).

- A composite key signs the whole preimage into the 4,732-byte signature field
  ``BE16(len) ‖ signature ‖ zero fill``. Its ECDSA P-384 part verifies, through
  the ``cryptography`` package and not the bridge, over RFC 10073's
  ``M' = Prefix ‖ Label ‖ u8(len(ctx)) ‖ ctx ‖ SHA-512(preimage)`` under the
  P-384 point the key's public key ends with, and under no other context or
  preimage.
- A recovery key signs a 16,224-byte SLH-DSA-SHA2-192s signature under the
  recovery context alone; a composite key refuses the recovery context.
- An unknown kind and an unregistered context are ``SCP-CRYPTO-4060``.
- A seed's ``repr`` names its kind and nothing else.

Skips when the native extension is not built.
"""

from __future__ import annotations

import hashlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from tests.conftest import skip_reason_if_extension_absent

try:
    from scp_sdk import _scp_core  # noqa: F401
except Exception as _exc:
    pytest.skip(skip_reason_if_extension_absent(_exc), allow_module_level=True)

from scp_sdk import CryptoError
from tests.harness_custody import KeyEventHarnessCustody

ROOT = "SCP-ROOT-SIGNATURE-V1"
ACTIVE = "SCP-ACTIVE-SIGNATURE-V1"
RECOVERY = "SCP-RECOVERY-SIGNATURE-V1"
PREIMAGE = b"a whole key-event preimage, spec 09 section 9.5.1"

COMPOSITE_PUBLIC_KEY_LEN = 2689
MLDSA87_PUBLIC_KEY_LEN = 2592
MLDSA87_SIGNATURE_LEN = 4627
SIGNATURE_FIELD_LEN = 4732
MAX_SIGNATURE_LEN = 4730
RECOVERY_PUBLIC_KEY_LEN = 48
RECOVERY_SIGNATURE_LEN = 16224

# RFC 10073 §2.2 Prefix and §6 Label of id-MLDSA87-ECDSA-P384-SHA512.
PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512"


def _signature(field: bytes) -> bytes:
    """The RFC 10073 signature a 4,732-byte field holds, after checking its form."""
    assert len(field) == SIGNATURE_FIELD_LEN
    length = int.from_bytes(field[:2], "big")
    assert MLDSA87_SIGNATURE_LEN < length <= MAX_SIGNATURE_LEN
    assert field[2 + length :] == bytes(SIGNATURE_FIELD_LEN - 2 - length)
    return field[2 : 2 + length]


def _p384_verifies(public_key: bytes, preimage: bytes, context: str, signature: bytes) -> bool:
    """Whether the ECDSA P-384 part of ``signature`` verifies over ``M'``."""
    point = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP384R1(), public_key[MLDSA87_PUBLIC_KEY_LEN:]
    )
    ctx = context.encode()
    m_prime = PREFIX + LABEL + bytes([len(ctx)]) + ctx + hashlib.sha512(preimage).digest()
    try:
        point.verify(signature[MLDSA87_SIGNATURE_LEN:], m_prime, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        return False
    return True


def test_a_composite_key_event_signature_verifies_under_its_key_and_context() -> None:
    custody = KeyEventHarnessCustody()
    key_id = custody.generate("composite")
    assert custody.kind(key_id) == "composite"
    public_key = custody.public_key(key_id)
    assert len(public_key) == COMPOSITE_PUBLIC_KEY_LEN

    signature = _signature(custody.sign_key_event(key_id, PREIMAGE, ROOT))
    assert _p384_verifies(public_key, PREIMAGE, ROOT, signature)
    assert not _p384_verifies(public_key, PREIMAGE, ACTIVE, signature)
    assert not _p384_verifies(public_key, PREIMAGE + b"!", ROOT, signature)

    # A second key signs under its own key only.
    other = custody.public_key(custody.generate("composite"))
    assert other != public_key
    assert not _p384_verifies(other, PREIMAGE, ROOT, signature)


def test_a_recovery_key_signs_under_the_recovery_context_alone() -> None:
    custody = KeyEventHarnessCustody()
    recovery = custody.generate("recovery")
    assert custody.kind(recovery) == "recovery"
    assert len(custody.public_key(recovery)) == RECOVERY_PUBLIC_KEY_LEN
    assert len(custody.sign_key_event(recovery, PREIMAGE, RECOVERY)) == RECOVERY_SIGNATURE_LEN

    with pytest.raises(CryptoError) as root_err:
        custody.sign_key_event(recovery, PREIMAGE, ROOT)
    assert root_err.value.code == "SCP-CRYPTO-4060"

    composite = custody.generate("composite")
    with pytest.raises(CryptoError) as recovery_err:
        custody.sign_key_event(composite, PREIMAGE, RECOVERY)
    assert recovery_err.value.code == "SCP-CRYPTO-4060"


def test_an_unknown_kind_or_context_is_refused() -> None:
    custody = KeyEventHarnessCustody()
    with pytest.raises(CryptoError) as kind_err:
        custody.generate("p256")
    assert kind_err.value.code == "SCP-CRYPTO-4060"

    key_id = custody.generate("composite")
    with pytest.raises(CryptoError) as context_err:
        custody.sign_key_event(key_id, PREIMAGE, "SCP-NOT-A-CONTEXT")
    assert context_err.value.code == "SCP-CRYPTO-4060"


def test_a_seed_repr_names_its_kind_only() -> None:
    custody = KeyEventHarnessCustody()
    composite = custody.generate("composite")
    recovery = custody.generate("recovery")
    assert custody.describe(composite) == "TestingKeyEventSeed { kind: Composite, .. }"
    assert custody.describe(recovery) == "TestingKeyEventSeed { kind: Recovery, .. }"
