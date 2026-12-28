"""``SCP.ucan_mint`` / ``SCP.ucan_delegate`` hand the caller's invocation
caveats to the bridge unchanged (spec 07 §7.3.8, "Caller-supplied caveats at
mint"), and a field outside the twelve refuses before the bridge is called."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from scp_sdk import InvocationCaveats, OutletKind, RateWindow


def _bridge() -> MagicMock:
    bridge = MagicMock()
    token = MagicMock()
    token.token_id = "t"
    token.issuer = "did:dht:zAlice"
    token.audience = "did:dht:zBob"
    token.expires_at = None
    token.capabilities = ["outlet_call:*"]
    token.proofs = []
    token.encoded = "h.p.s"
    bridge.ucan_mint.return_value = token
    bridge.ucan_delegate.return_value = token
    return bridge


EVERY_FIELD = InvocationCaveats(
    amount_max_per_call=100,
    amount_max_cumulative=2**64 - 1,
    valid_from=1000,
    valid_until=4_000_000_000,
    hours_of_day=0x00FFFFFF,
    days_of_week=0x7F,
    max_calls=50,
    rate_window=RateWindow(max=10, window_secs=60),
    input_schema='{"type":"object"}',
    allowed_adapters=["x402"],
    allowed_target_dids=["did:dht:zTarget"],
    origin_kind=OutletKind.Action,
)


class TestUcanCaveatsPassThrough:
    async def test_mint_hands_every_field_to_the_bridge_unchanged(self) -> None:
        from scp_sdk.scp import SCP

        scp = MagicMock()
        scp._native = _bridge()
        await SCP.ucan_mint(scp, "ctx", "did:dht:zBob", ["outlet_call:*"], None, EVERY_FIELD)
        assert scp._native.ucan_mint.call_args[0][4] == {
            "amount_max_per_call": 100,
            "amount_max_cumulative": 2**64 - 1,
            "valid_from": 1000,
            "valid_until": 4_000_000_000,
            "hours_of_day": 0x00FFFFFF,
            "days_of_week": 0x7F,
            "max_calls": 50,
            "rate_window": {"max": 10, "window_secs": 60},
            "input_schema": '{"type":"object"}',
            "allowed_adapters": ["x402"],
            "allowed_target_dids": ["did:dht:zTarget"],
            "origin_kind": "Action",
        }

    async def test_mint_without_caveats_passes_none(self) -> None:
        from scp_sdk.scp import SCP

        scp = MagicMock()
        scp._native = _bridge()
        await SCP.ucan_mint(scp, "ctx", "did:dht:zBob", ["messages:read"])
        assert scp._native.ucan_mint.call_args[0][4] is None

    async def test_delegate_hands_the_overlay_to_the_bridge(self) -> None:
        from scp_sdk.scp import SCP

        scp = MagicMock()
        scp._native = _bridge()
        await SCP.ucan_delegate(
            scp,
            "ctx",
            "did:dht:zBob",
            "did:dht:zCarol",
            "parent",
            ["outlet_call:*"],
            InvocationCaveats(max_calls=4),
        )
        assert scp._native.ucan_delegate.call_args[0][5] == {"max_calls": 4}

    def test_an_unknown_caveat_field_refuses(self) -> None:
        with pytest.raises(TypeError, match="max_spend"):
            InvocationCaveats(max_spend=1)  # type: ignore[call-arg]

    async def test_a_dict_in_place_of_the_dataclass_refuses(self) -> None:
        from scp_sdk.scp import SCP

        scp = MagicMock()
        scp._native = _bridge()
        with pytest.raises(TypeError, match="InvocationCaveats"):
            await SCP.ucan_mint(
                scp,
                "ctx",
                "did:dht:zBob",
                ["outlet_call:*"],
                None,
                {"max_spend": 1},  # type: ignore[arg-type]
            )
        scp._native.ucan_mint.assert_not_called()
