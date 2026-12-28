"""The SDK's composite signing custody-host helpers against spec §25 Vector 158.

``scp_sdk.composite_public_key`` and ``scp_sdk.sign_with_composite_seed``
(spec 09 §9.5, spec §17.8), the two functions a custody provider calls when its
key store runs no composite ML-DSA-87 + ECDSA P-384 signer:

- Vector 158's 32-byte seed gives the 2,689-byte public key whose SHA-256 the
  spec prints, and signs a 4,732-byte signature field;
- a seed that is not 32 bytes or is all zero, a context string §9.5 does not
  register, and the recovery context, which belongs to SLH-DSA, are each the
  custody error ``SCP-CRYPTO-4060``.

Skips when the native extension is not built.
"""

from __future__ import annotations

import hashlib

import pytest

from tests.conftest import skip_reason_if_extension_absent

try:
    from scp_sdk import _scp_core  # noqa: F401
except Exception as _exc:
    pytest.skip(skip_reason_if_extension_absent(_exc), allow_module_level=True)

from scp_sdk import CryptoError, composite_public_key, sign_with_composite_seed

# §25 Vector 158, copied from the spec.
SEED = bytes(range(32))
PUBLIC_SHA256 = "58fb00a1fd829a41cfe58ec7cb0c622a1eb6d7a20e3821f00854713d7a6e6baa"
PUBLIC_KEY_LEN = 2689
SIGNATURE_LEN = 4732
MESSAGE = b"composite-host-helpers"


def test_public_key_and_signature_follow_vector_158() -> None:
    public = composite_public_key(bytearray(SEED))
    assert len(public) == PUBLIC_KEY_LEN
    assert hashlib.sha256(public).hexdigest() == PUBLIC_SHA256
    assert len(sign_with_composite_seed(SEED, MESSAGE, "SCP-ACTIVE-SIGNATURE-V1")) == SIGNATURE_LEN
    # The MLS content context is the empty string (spec 09 §9.5).
    assert len(sign_with_composite_seed(SEED, MESSAGE, "")) == SIGNATURE_LEN


@pytest.mark.parametrize("seed", [b"", bytes(31), bytes(33), bytes(32)])
def test_a_malformed_seed_is_refused(seed: bytes) -> None:
    with pytest.raises(CryptoError) as public_err:
        composite_public_key(seed)
    assert public_err.value.code == "SCP-CRYPTO-4060"
    with pytest.raises(CryptoError) as sign_err:
        sign_with_composite_seed(seed, MESSAGE, "SCP-ACTIVE-SIGNATURE-V1")
    assert sign_err.value.code == "SCP-CRYPTO-4060"


@pytest.mark.parametrize("context", ["SCP-NOT-A-REGISTERED-CONTEXT", "SCP-RECOVERY-SIGNATURE-V1"])
def test_an_unregistered_or_recovery_context_is_refused(context: str) -> None:
    with pytest.raises(CryptoError) as err:
        sign_with_composite_seed(SEED, MESSAGE, context)
    assert err.value.code == "SCP-CRYPTO-4060"
