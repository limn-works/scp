"""The SDK's MLKEM1024-P384 custody-host helpers against spec §25 Vector 154.

``scp_sdk.mlkem1024p384_public_key`` and ``scp_sdk.mlkem1024p384_decapsulate``
(ADR-073 decision 7), the two functions a custody provider calls when its key
store runs no ML-KEM:

- Vector 154's 32-byte ``skRm`` seed gives the 1,665-byte ``pkRm`` whose
  SHA-256 the spec prints, and decapsulates the vector's ``enc`` to its
  ``shared_secret``;
- a wrong-length seed is rejected with ``SCP-VALID-7005``, and a wrong-length
  ``enc`` with ``SCP-CRYPTO-4076``, the code every custody reports for it.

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

from scp_sdk import (
    CryptoError,
    ValidationError,
    mlkem1024p384_decapsulate,
    mlkem1024p384_public_key,
)

# §25 Vector 154 (draft-ietf-hpke-pq-05 Appendix A.6.1), copied from the spec.
SK_RM = bytes.fromhex("0ba4a1ff718a4444da0016d59f449e28d8abdeac107ee105e5ac0dc1e8219b37")
PK_RM_SHA256 = "2fa438cda8bdfa993e8286a31a3c7d90766dacd114131cd5dfecf466eab936e3"
SHARED_SECRET = "226311ca7023793ede9bd9503137298e036add770ea5a6c46efbd17e2c1a0855"
ENC = bytes.fromhex(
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
)


def test_public_key_and_decapsulate_reproduce_vector_154() -> None:
    public = mlkem1024p384_public_key(SK_RM)
    assert len(public) == 1665
    assert hashlib.sha256(public).hexdigest() == PK_RM_SHA256
    assert mlkem1024p384_decapsulate(bytearray(SK_RM), ENC).hex() == SHARED_SECRET


@pytest.mark.parametrize("size", [0, 31, 33, 64])
def test_a_seed_that_is_not_32_bytes_is_refused(size: int) -> None:
    with pytest.raises(ValidationError) as public_err:
        mlkem1024p384_public_key(bytes(size))
    assert public_err.value.code == "SCP-VALID-7005"
    with pytest.raises(ValidationError) as decap_err:
        mlkem1024p384_decapsulate(bytes(size), ENC)
    assert decap_err.value.code == "SCP-VALID-7005"


@pytest.mark.parametrize("size", [0, 1664, 1666])
def test_an_enc_that_is_not_1665_bytes_is_refused(size: int) -> None:
    with pytest.raises(CryptoError) as err:
        mlkem1024p384_decapsulate(SK_RM, ENC[:size] if size < len(ENC) else ENC + b"\x00")
    assert err.value.code == "SCP-CRYPTO-4076"
