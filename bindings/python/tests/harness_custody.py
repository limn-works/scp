"""Test-harness custody: the in-memory key store, which the SDK cannot name.

Spec 03 section 3.2.2 states that an SDK's custody type carries
``encrypted_file`` and ``os_keystore`` and no other member, and that
``in_memory`` is a testing-build affordance, "never a peer of the two request
values". :class:`scp_sdk.types.CustodyType` therefore has no in-memory member,
and these helpers pass the raw string to the PyO3 bridge instead of going
through :meth:`scp_sdk.SCP.identity_create`.

Only a bridge built with the ``testing`` cargo feature
(``maturin develop --features testing``) accepts the string. A bridge built
without it answers ``SCP-IDENT-1008`` and builds nothing, so a test that calls
these helpers fails on a shipped build instead of reaching a weaker backend.

:class:`KeyEventHarnessCustody` signs key events through the bridge's
``testing``-only key-event export, with each seed held in Rust memory
(PQ-013).

This module sits under ``tests/``, which no wheel packages, and
``scp_sdk`` neither imports nor re-exports it.
"""

from __future__ import annotations

import asyncio
from typing import Any

from scp_sdk import SCP
from scp_sdk.errors import _bridge_cause, _coded_bridge_error
from scp_sdk.identity import Identity

#: The raw custody string a ``testing`` bridge build accepts for the in-memory
#: key store (spec 03 section 3.2.2).
IN_MEMORY_CUSTODY = "in_memory"


def create_in_memory_native_identity(native: Any, seed: bytes | None = None) -> Any:
    """Create an in-memory identity on a raw ``_scp_core.SCP`` and return its
    native ``PyIdentity`` handle.

    For a synchronous fixture that holds the native instance, not an
    :class:`scp_sdk.SCP`.  ``seed`` is the ADR-046 cross-bridge parity seed;
    ``None`` lets the in-memory backend draw its keys from the OS RNG.
    """
    if seed is None:
        return native.identity_create(IN_MEMORY_CUSTODY)
    return native.identity_create(IN_MEMORY_CUSTODY, seed)


async def create_in_memory_identity(scp: SCP, seed: bytes | None = None) -> Identity:
    """Create an identity whose keys live in the test-only in-memory key store.

    ``seed`` is the ADR-046 cross-bridge parity seed; ``None`` lets the
    in-memory backend draw its keys from the OS RNG.
    """
    raw = await asyncio.to_thread(create_in_memory_native_identity, scp._native, seed)
    return Identity(raw)


class KeyEventHarnessCustody:
    """Test-harness custody of key-event keys whose seeds stay in Rust memory.

    A production host-callback custody holds no key-event key
    (``17-persistence-and-storage.md`` §17.8), so a harness that signs a key
    event goes through the bridge's ``testing``-only export (PQ-013): each key
    is a ``_scp_core.TestingKeyEventSeed``, which keeps its seed in Rust memory
    and wipes it on drop, and :meth:`sign_key_event` signs through
    ``_scp_core.testing_sign_key_event``. Python never sees a seed byte.

    A bridge built without the ``testing`` feature has neither export, so a
    test that uses this class fails on a shipped build.
    """

    def __init__(self) -> None:
        self._seeds: dict[str, Any] = {}

    @staticmethod
    def _native() -> Any:
        from scp_sdk import _scp_core

        return _scp_core

    def generate(self, kind: str) -> str:
        """Mint a ``"composite"`` or ``"recovery"`` key-event key; return its id.

        Raises:
            CryptoError: ``SCP-CRYPTO-4060`` for any other kind.
        """
        try:
            seed = self._native().testing_key_event_seed_generate(kind)
        except Exception as exc:
            raise _coded_bridge_error(exc) from _bridge_cause(exc)
        key_id = str(len(self._seeds) + 1)
        self._seeds[key_id] = seed
        return key_id

    def kind(self, key_id: str) -> str:
        """``"composite"`` or ``"recovery"``."""
        return str(self._seeds[key_id].kind)

    def public_key(self, key_id: str) -> bytes:
        """2,689 bytes for a composite key, 48 for a recovery key."""
        return bytes(self._seeds[key_id].public_key)

    def describe(self, key_id: str) -> str:
        """The seed object's ``repr``, which names its kind and nothing else."""
        return repr(self._seeds[key_id])

    def sign_key_event(self, key_id: str, preimage: bytes, context: str) -> bytes:
        """Sign a whole §9.5.1 key-event ``preimage`` under the §9.5 ``context``.

        Returns the 4,732-byte signature field for a composite key and the
        16,224-byte SLH-DSA signature for a recovery key.

        Raises:
            CryptoError: ``SCP-CRYPTO-4060`` for an unregistered context, the
                recovery context on a composite key, or any other context on
                a recovery key.
        """
        try:
            return bytes(
                self._native().testing_sign_key_event(self._seeds[key_id], preimage, context)
            )
        except Exception as exc:
            raise _coded_bridge_error(exc) from _bridge_cause(exc)
