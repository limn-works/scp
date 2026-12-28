"""Tests for the ADR-049 Phase 2J invite / joiner handshake SDK wrappers.

Covers :meth:`scp_sdk.SCP.reserve_key_package` (step 1),
:meth:`scp_sdk.SCP.invite_member` (creator side; FFI-02 Option A), and
:meth:`scp_sdk.SCP.context_join_from_welcome` (joiner side, reshaped to take a
:class:`scp_sdk.SealedInvitation`):

- Mock-based delegation: the wrappers forward their arguments to the PyO3
  ``_native`` bridge in order, return the reservation tuple unchanged, project
  the invite outcome into the :data:`scp_sdk.InviteMemberOutcome` union, and wrap
  the joined handle in a :class:`~scp_sdk.context.Context` scoped to the joiner.
  No Rust extension required (the join wrapper's native-projection seam,
  ``_to_native_sealed``, is patched).
- Real-FFI (skips without the native module): ``reserve_key_package`` mints a
  real single-use MLS ``KeyPackage``; ``invite_member`` seals a real bundle for a
  SingleAdmin context (0xFF02-capable KeyPackage, §5.13.3 / valn0502, fixed in
  9fe3b4c9b); and the ops fail closed for a non-locally-custodied DID / unknown
  context (the same trust model as ``context_create``).

See ``.docs/adrs/ADR-049-actor-per-context.md`` §9 (Deferred Work 1) and
``crates/scp-ffi/AGENTS.md``.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from scp_sdk.context import Context
from scp_sdk.outlets import OutletRegistrationPolicy
from scp_sdk.scp import (
    Sealed,
    SealedInvitation,
)
from tests._native_doubles import native_context_handle
from tests.conftest import skip_reason_if_extension_absent
from tests.harness_custody import create_in_memory_identity

# ---------------------------------------------------------------------------
# Helpers — minimal bridge mocks (mirrors tests/test_context.py)
# ---------------------------------------------------------------------------


def _make_scp(native_mock: MagicMock | None = None) -> MagicMock:
    """Return a mock ``SCP`` wrapper with a ``_native`` attached.

    Tests call the real :meth:`SCP.<op>` methods via ``SCP.<op>(scp_mock, ...)``
    so the bound wrapper delegates to the mocked ``_native``.
    """
    scp = MagicMock()
    scp._native = native_mock if native_mock is not None else MagicMock()
    return scp


# A syntactically-valid 64-hex context id (ADR-056) for FFI-boundary validation.
_HEX_CTX_ID = "a" * 64
_CREATOR_DID = "did:dht:z6MkCreatorAbc"
# An `enc` of the MLKEM1024-P384 encapsulation's 1,665 bytes (spec 09 §9.5)
# for the mock delegation tests, which forward it opaquely. The real-FFI join
# test uses §25 Vector 154's valid `enc`, which passes the runtime's check.
_MOCK_ENC = bytes(range(256)) * 6 + bytes(range(129))


def _sealed() -> SealedInvitation:
    """A representative SDK :class:`SealedInvitation` for delegation tests."""
    return SealedInvitation(
        context_id=_HEX_CTX_ID,
        creator_did=_CREATOR_DID,
        enc=_MOCK_ENC,
        ciphertext=b"sealed-bundle-ct",
    )


# ---------------------------------------------------------------------------
# SCP.reserve_key_package — mock delegation
# ---------------------------------------------------------------------------


class TestReserveKeyPackageDelegation:
    """Verify :meth:`SCP.reserve_key_package` parameter forwarding."""

    async def test_forwards_owning_did(self) -> None:
        from scp_sdk.scp import SCP

        native = MagicMock()
        native.reserve_key_package.return_value = ("res-id-1", b"\x01\x02\x03")
        scp = _make_scp(native)

        await SCP.reserve_key_package(scp, "did:dht:z6MkAlice")

        native.reserve_key_package.assert_called_once_with("did:dht:z6MkAlice")

    async def test_returns_reservation_tuple_unchanged(self) -> None:
        from scp_sdk.scp import SCP

        native = MagicMock()
        native.reserve_key_package.return_value = ("res-id-2", b"kp-public-bytes")
        scp = _make_scp(native)

        result = await SCP.reserve_key_package(scp, "did:dht:z6MkAlice")

        assert result == ("res-id-2", b"kp-public-bytes")
        reservation_id, key_package_public = result
        assert reservation_id == "res-id-2"
        assert key_package_public == b"kp-public-bytes"

    async def test_propagates_bridge_error(self) -> None:
        from scp_sdk.scp import SCP

        native = MagicMock()
        native.reserve_key_package.side_effect = RuntimeError(
            "reserve_key_package failed: not locally custodied"
        )
        scp = _make_scp(native)

        with pytest.raises(RuntimeError, match="not locally custodied"):
            await SCP.reserve_key_package(scp, "did:dht:z6MkStranger")


# ---------------------------------------------------------------------------
# SCP.context_join_from_welcome — mock delegation
# ---------------------------------------------------------------------------


class TestContextJoinFromWelcomeDelegation:
    """Verify :meth:`SCP.context_join_from_welcome` forwarding + wrapping.

    The wrapper projects the SDK :class:`SealedInvitation` into the native
    ``PySealedInvitation`` via ``scp_sdk.scp._to_native_sealed`` (which needs the
    extension). These pure-Python delegation tests patch that seam with an
    identity function so forwarding can be asserted against the SDK dataclass —
    the real projection is exercised by the real-FFI happy path below.
    """

    async def test_forwards_all_args_in_order(self) -> None:
        from scp_sdk.scp import SCP

        native = MagicMock()
        native.context_join_from_welcome.return_value = native_context_handle()
        scp = _make_scp(native)
        sealed = _sealed()

        with patch("scp_sdk.scp._to_native_sealed", side_effect=lambda s: s):
            await SCP.context_join_from_welcome(
                scp,
                "did:dht:z6MkJoiner",
                sealed,
                "res-id-3",
            )

        # Reshaped signature: (owning_did, sealed, reservation_id). The loose
        # creator_did/context_id/params/welcome_bytes are gone — they now travel
        # inside the sealed, authenticated bundle.
        native.context_join_from_welcome.assert_called_once_with(
            "did:dht:z6MkJoiner",
            sealed,
            "res-id-3",
        )

    async def test_returns_context_scoped_to_joiner(self) -> None:
        from scp_sdk.scp import SCP

        native = MagicMock()
        native.context_join_from_welcome.return_value = native_context_handle()
        scp = _make_scp(native)

        with patch("scp_sdk.scp._to_native_sealed", side_effect=lambda s: s):
            ctx = await SCP.context_join_from_welcome(
                scp,
                "did:dht:z6MkJoiner",
                _sealed(),
                "res-id-4",
            )

        assert isinstance(ctx, Context)
        assert ctx.context_id == "ctx-test-abc123"
        # The joined context is scoped to the JOINER, not the creator, so the
        # joiner fans out under its own derived §9.10.4 routing pseudonym.
        assert ctx.identity_did == "did:dht:z6MkJoiner"

    async def test_propagates_bridge_error(self) -> None:
        from scp_sdk.scp import SCP

        native = MagicMock()
        native.context_join_from_welcome.side_effect = RuntimeError(
            "context_join_from_welcome failed: joiner not locally custodied"
        )
        scp = _make_scp(native)

        with (
            patch("scp_sdk.scp._to_native_sealed", side_effect=lambda s: s),
            pytest.raises(RuntimeError, match="not locally custodied"),
        ):
            await SCP.context_join_from_welcome(
                scp,
                "did:dht:z6MkStranger",
                _sealed(),
                "res-id-5",
            )


# ---------------------------------------------------------------------------
# SCP.invite_member — mock delegation
# ---------------------------------------------------------------------------


class TestInviteMemberDelegation:
    """Verify :meth:`SCP.invite_member` forwarding + outcome projection.

    The wrapper forwards its five args in order to the native bridge and maps
    the returned ``PyInviteMemberOutcome`` (a ``bundle`` + ``delivered``) into
    the SDK :class:`Sealed` outcome. Today the only outcome is ``Sealed``; a
    voting-governed context raises at the native bridge (governed-context
    invitations are not yet implemented) and is surfaced as an exception.
    """

    @staticmethod
    def _native_sealed_outcome(
        *,
        enc: bytes = _MOCK_ENC,
        ciphertext: bytes = b"ct",
        delivered: bool = True,
    ) -> SimpleNamespace:
        """A stand-in for the native ``PyInviteMemberOutcome`` (bundle + flag)."""
        return SimpleNamespace(
            bundle=SimpleNamespace(
                context_id=_HEX_CTX_ID,
                creator_did=_CREATOR_DID,
                enc=enc,
                ciphertext=ciphertext,
            ),
            delivered=delivered,
        )

    async def test_forwards_all_args_in_order(self) -> None:
        from scp_sdk.scp import SCP

        native = MagicMock()
        native.invite_member.return_value = self._native_sealed_outcome()
        scp = _make_scp(native)

        await SCP.invite_member(
            scp,
            _HEX_CTX_ID,
            _CREATOR_DID,
            "did:dht:z6MkInvitee",
            b"invitee-key-package",
        )

        native.invite_member.assert_called_once_with(
            _HEX_CTX_ID,
            _CREATOR_DID,
            "did:dht:z6MkInvitee",
            b"invitee-key-package",
        )

    async def test_maps_sealed_outcome(self) -> None:
        from scp_sdk.scp import SCP

        native = MagicMock()
        native.invite_member.return_value = self._native_sealed_outcome(
            enc=_MOCK_ENC,
            ciphertext=b"sealed-ct",
            delivered=False,
        )
        scp = _make_scp(native)

        outcome = await SCP.invite_member(
            scp, _HEX_CTX_ID, _CREATOR_DID, "did:dht:z6MkInvitee", b"kp"
        )

        # The outcome carries a SealedInvitation `bundle` directly usable as the
        # join input — no manual re-assembly.
        assert isinstance(outcome, Sealed)
        assert isinstance(outcome.bundle, SealedInvitation)
        assert outcome.bundle.context_id == _HEX_CTX_ID
        assert outcome.bundle.creator_did == _CREATOR_DID
        assert outcome.bundle.enc == _MOCK_ENC
        assert outcome.bundle.ciphertext == b"sealed-ct"
        assert outcome.delivered is False

    async def test_propagates_bridge_error(self) -> None:
        from scp_sdk.scp import SCP

        native = MagicMock()
        native.invite_member.side_effect = RuntimeError("invite_member failed: no live context")
        scp = _make_scp(native)

        with pytest.raises(RuntimeError, match="no live context"):
            await SCP.invite_member(scp, _HEX_CTX_ID, _CREATOR_DID, "did:dht:z6MkInvitee", b"kp")


# ---------------------------------------------------------------------------
# Real-FFI — skips without the native module (maturin develop first)
# ---------------------------------------------------------------------------

_NATIVE_SKIP_REASON: str | None
try:
    from scp_sdk import _scp_core  # noqa: F401  (installed as scp_sdk._scp_core)

    _NATIVE_SKIP_REASON = None
except Exception as _exc:
    _NATIVE_SKIP_REASON = skip_reason_if_extension_absent(_exc)

pytestmark_native = pytest.mark.skipif(
    _NATIVE_SKIP_REASON is not None,
    reason=_NATIVE_SKIP_REASON or "",
)


@pytestmark_native
class TestJoinerHandshakeRealFfi:
    """Joiner handshake through the real PyO3 bridge."""

    async def test_reserve_key_package_returns_reservation_and_public_bytes(self, scp) -> None:
        identity = await create_in_memory_identity(scp)

        reservation_id, key_package_public = await scp.reserve_key_package(identity.did)

        assert isinstance(reservation_id, str)
        assert reservation_id
        # Only the PUBLIC KeyPackage bytes cross the FFI boundary.
        assert isinstance(key_package_public, (bytes, bytearray))
        assert len(key_package_public) > 0

    async def test_reserve_key_package_rejects_non_custodied_identity(self, scp) -> None:
        # A DID that was never created locally is not locally custodied — the
        # reservation must fail closed (same trust model as context_create).
        with pytest.raises(Exception):
            await scp.reserve_key_package("did:dht:z6MkNeverCustodiedHere")

    async def test_context_join_from_welcome_rejects_non_custodied_joiner(self, scp) -> None:
        # The joiner's routing pseudonym is DERIVED from its local custody. A
        # non-custodied joiner hard-fails at the derivation seam BEFORE the
        # single-use KeyPackage is consumed. `enc` is §25 Vector 154's valid
        # MLKEM1024-P384 encapsulation, so the rejection is the custody gate,
        # not the runtime's `enc` check.
        from tests.test_mlkem1024p384_host_helpers import ENC

        sealed = SealedInvitation(
            context_id=_HEX_CTX_ID,
            creator_did=_CREATOR_DID,
            enc=ENC,
            ciphertext=b"not-a-real-sealed-bundle",
        )
        with pytest.raises(Exception, match="SCP-IDENT-1054"):
            await scp.context_join_from_welcome(
                "did:dht:z6MkNeverCustodiedHere",
                sealed,
                "bogus-reservation-id",
            )


@pytestmark_native
class TestInviteMemberRealFfi:
    """`invite_member` through the real PyO3 bridge."""

    async def test_invite_member_rejects_unknown_context(self, scp) -> None:
        # A custodied inviter + a real context so the supervisor is attached and
        # signing-key resolution succeeds; then the live-context lookup for a
        # DIFFERENT (non-existent) context fails.
        creator = await create_in_memory_identity(scp)
        await scp.context_create(
            creator.did,
            {
                "mode": "encrypted",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
                "ceiling": ["member:invite"],
            },
        )

        unknown_ctx = "d" * 64
        with pytest.raises(Exception, match="no live context"):
            await scp.invite_member(
                unknown_ctx,
                creator.did,
                "did:dht:z6MkInviteeUnknownCtx",
                b"bogus-key-package",
            )

    async def test_invite_member_rejects_non_custodied_inviter(self, scp) -> None:
        # A non-locally-custodied inviter fails at signing-key resolution, before
        # any context lookup.
        with pytest.raises(Exception):
            await scp.invite_member(
                "e" * 64,
                "did:dht:z6MkNoSuchInviterIdentity",
                "did:dht:z6MkInviteeUncustodied",
                b"bogus-key-package",
            )

    async def test_invite_member_seals_for_single_admin_context(self, scp) -> None:
        # Happy path: a SingleAdmin creator invites a real, KeyPackage-reserved
        # invitee. The invite is unilateral and returns a `Sealed` outcome. The
        # invitee's reserved KeyPackage declares the 0xFF02 context-binding
        # capability (§5.13.3, valn0502; fixed in 9fe3b4c9b), so the MLS add
        # succeeds instead of failing the group-context-extension round-trip.
        creator = await create_in_memory_identity(scp)
        # The invite is routed through the actor's governance gate, which checks
        # the proposer's `governance:propose` capability before auto-executing —
        # that is the ONLY capability enforced for the invite. The SingleAdmin
        # creator holds every capability in the declared ceiling, so the ceiling
        # below declares `governance:propose`; a ceiling without it cannot invite.
        ctx = await scp.context_create(
            creator.did,
            {
                "mode": "encrypted",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
                "ceiling": [
                    "messages:read",
                    "messages:write",
                    "role:assign",
                    "member:invite",
                    "member:remove",
                    "governance:propose",
                    "governance:vote",
                    "context:close",
                ],
            },
        )

        invitee = await create_in_memory_identity(scp)
        reservation_id, invitee_kp = await scp.reserve_key_package(invitee.did)
        assert reservation_id
        assert len(invitee_kp) > 0

        outcome = await scp.invite_member(ctx.context_id, creator.did, invitee.did, invitee_kp)

        # The outcome carries a SealedInvitation `bundle` directly usable as the
        # join input (no re-assembly): its fields are exactly the
        # `context_join_from_welcome` `sealed` parameter shape. The two-instance
        # join runs in the PyO3 bridge's
        # `invite_then_join_across_two_instances_*` tests: a single instance
        # cannot self-join its own context (first-writer-wins rejects the
        # second actor for the same context id), and two PyO3 instances do not
        # share a DHT from Python.
        assert isinstance(outcome, Sealed)
        assert isinstance(outcome.bundle, SealedInvitation)
        assert outcome.bundle.context_id == ctx.context_id
        assert outcome.bundle.creator_did == creator.did
        # The bundle is sealed to the invitee KeyPackage's MLKEM1024-P384
        # wrapping key: `enc` is the 1,665-byte encapsulation (spec 09 §9.5),
        # whose P-384 part, its last 97 bytes, is an uncompressed point.
        assert isinstance(outcome.bundle.enc, (bytes, bytearray))
        assert len(outcome.bundle.enc) == 1665
        assert outcome.bundle.enc[1665 - 97] == 0x04
        assert isinstance(outcome.bundle.ciphertext, (bytes, bytearray))
        assert len(outcome.bundle.ciphertext) > 0
        assert isinstance(outcome.delivered, bool)

    # NOTE: the governed-context refusal (`invite_member` raising for a voting
    # context) is NOT exercisable through this SDK: the PyO3 bridge accepts only
    # `governance: { model: "single_admin" }` at `context_create` (a voting context cannot be
    # stood up here), so the runtime's voting-context `Err` path has no reachable
    # SDK entry point. It is covered at the runtime layer
    # (`spawn_from_welcome_tests::invite_member_into_voting_context_is_rejected`).
