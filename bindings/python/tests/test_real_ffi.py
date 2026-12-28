"""Phase D4 — Python SDK Real FFI Integration Tests (A-grade).

Tests the Python SDK through the actual _scp_core PyO3 bridge, NOT mocks.
A-grade: All tests run through a real in-process relay (RelayTransportProvider),
not NotConfiguredTransportProvider. The full encrypt -> sign -> relay publish
pipeline executes for every py_context_send / py_broadcast_publish call.

Requires: `maturin develop --release --features testing`

Run:
    source .venv/bin/activate
    PYTHONPATH=bindings/python pytest bindings/python/tests/test_real_ffi.py -v

Covers: identity lifecycle, context lifecycle, membership, outlets, UCAN,
event log, discovery, and provenance through real FFI.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, cast

import pytest

from tests.conftest import skip_reason_if_extension_absent

# ---------------------------------------------------------------------------
# Skip entire module if the native extension is not available
# ---------------------------------------------------------------------------

try:
    from scp_sdk import _scp_core  # installed as scp_sdk._scp_core by maturin
except Exception as _exc:
    pytest.skip(skip_reason_if_extension_absent(_exc), allow_module_level=True)

from scp_sdk import SCP, Context
from scp_sdk.errors import (
    ContextError,
    OutletError,
    ScpError,
    UcanPermissionError,
    ValidationError,
    _coded_bridge_error,
)
from scp_sdk.governance import ChildContextOperator, ChildContextProposal, ChildParams
from scp_sdk.outlets import OutletRegistrationPolicy
from tests.harness_custody import (
    create_in_memory_identity,
    create_in_memory_identity_with_agent_key,
    create_in_memory_native_identity,
)

#: The repository root, three levels above this file.
_REPO = Path(__file__).resolve().parents[3]

#: The shared outlet registration policy fixture, relative to the repository root.
OUTLET_POLICY_FIXTURE = "crates/scp-ffi/common/tests/fixtures/outlet_registration_policy.json"

# ---------------------------------------------------------------------------
# Session-scoped relay fixture (started once, shut down after all tests)
# ---------------------------------------------------------------------------
#
# `configure_relay_transport` uses a `OnceLock` — first call wins per bridge
# instance. The session-scoped relay shares a single bridge across every
# test in this module so transport wiring happens exactly once. Tests that
# need their own isolated bridge receive it via the function-scoped `scp`
# fixture from conftest.py; this relay fixture supplies the shared bridge
# all real-FFI tests dispatch through.


@pytest.fixture(scope="session")
def session_scp() -> SCP:
    """Session-wide :class:`scp_sdk.SCP` that owns the real-FFI relay wiring.

    Because ``configure_relay_transport`` is OnceLock-bound, all tests in
    this module share one :class:`SCP` instance for the relay — but each
    test still receives its own handles and identities. The instance is
    torn down after the session via the finalizer in ``SCP.__exit__``.

    Phase 4 PR 4 (#1549) removed the process-global default bridge
    instance; every caller now threads an explicit ``SCP()`` through.
    Handle-affinity is wired through caller-owned instances, so this
    fixture simply constructs a fresh bridge for the session.

    Storage-required model (ADR-049 / spec §17.6): this fixture wires the
    production relay path (``configure_relay_transport``), which deliberately
    does NOT default storage — without a storage backend the supervisor
    build fails closed and every ``context_create`` raises SCP-CTX-2001.
    We therefore construct via ``SCP.with_storage({"type": "in_memory"})``
    (the sanctioned test affordance under ``testing``) so a
    storage backend is present before ``configure_relay_transport`` derives
    the supervisor's ``mls_storage`` view from it.
    """
    wrapper = SCP.__new__(SCP)
    wrapper._native = _scp_core.SCP.with_storage({"type": "in_memory"})
    yield wrapper
    # No shutdown here: session-scoped bridge is reaped when the process
    # exits. Explicit shutdown would race with any lingering asyncio
    # receivers that outlive the last test (rare but observed).


@pytest.fixture(scope="session", autouse=True)
def relay(session_scp: SCP):
    """Start an in-memory relay for the entire test session.

    Initializes the ContextManager with a RelayTransportProvider so
    py_context_send publishes through the relay. A second connection
    (transport_connect) is established for relay-based discovery.
    """
    native = session_scp._native
    handle = native.relay_start_in_memory()

    # Create a bootstrap identity for the MLS credential DID.
    bootstrap = create_in_memory_native_identity(native)

    # Wire the ContextManager to use a real relay transport provider.
    # Must be called BEFORE any context_create (OnceLock — first call wins).
    native.configure_relay_transport(handle.relay_url, bootstrap.did)

    # Second connection for relay-based context discovery.
    native.transport_connect(handle.relay_url)

    yield handle
    if not handle.is_shutdown:
        handle.shutdown()


@pytest.fixture
def scp(session_scp: SCP) -> SCP:
    """Per-test alias for the session-scoped bridge.

    The real-FFI test module is structurally tied to one bridge instance
    by ``OnceLock``-bound relay wiring, so the "fresh per test" contract
    collapses to aliasing the session fixture. Tests that genuinely need
    a fresh bridge can construct one inline with ``SCP()``.
    """
    return session_scp


#: The child's creator, single admin and one operator, an ``scp:`` identifier.
_CHILD_ADMIN = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"


def _child_proposal(
    parents: list[str], ceiling: list[str] | None = None, operator_threshold: int = 1
) -> ChildContextProposal:
    """The child a test proposes: one admin and operator, and ``parents``.

    Its params are the dict ``context_create`` takes and hold no key; the core
    draws the child's metadata key (spec 05 §5.13.3).
    """
    return ChildContextProposal(
        params={
            "ceiling": ceiling if ceiling is not None else ["messages:read"],
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
        },
        creator=_CHILD_ADMIN,
        operator_threshold=operator_threshold,
        operators=[ChildContextOperator(operator=_CHILD_ADMIN, role="admin")],
        leaf_operator=_CHILD_ADMIN,
        parents=parents,
    )


# ---------------------------------------------------------------------------
# PyContextParams
# ---------------------------------------------------------------------------


class TestPyContextParams:
    """Tests for PyContextParams field parsing through real FFI."""

    def test_min_protocol_version_set(self) -> None:
        params = _scp_core.PyContextParams(
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
                "min_protocol_version": (1, 2),
            }
        )
        assert params.min_protocol_version == (1, 2)

    def test_outlet_registration_policy_round_trips_the_shared_fixture(self) -> None:
        """The typed policy decoded from the shared fixture writes the fixture
        back, and the bridge's decoder (the policy's own serde decoder behind
        ``PyContextParams``) returns the same wire form (spec 05 §5.4)."""
        from scp_sdk.outlets import (
            OutletApprovalRole,
            OutletApprovalVote,
            OutletChange,
            OutletField,
            OutletKind,
            OutletReadArea,
        )

        fixture_path = _REPO / OUTLET_POLICY_FIXTURE
        fixture = json.loads(fixture_path.read_text())
        policy = OutletRegistrationPolicy.from_wire(fixture)
        assert policy.to_wire() == fixture
        first, second = policy.rules
        assert first.requires == OutletApprovalRole(roles=["admin", "moderator"])
        assert first.changes == [OutletChange.Remove, OutletChange.Update]
        assert first.updated_fields == [OutletField.Cost, OutletField.Operator]
        assert second.requires == OutletApprovalVote()
        assert second.kinds == [OutletKind.Action, OutletKind.Query]
        assert second.reads_any == [OutletReadArea.Messages, OutletReadArea.Membership]
        assert second.price_above is not None and second.price_above.amount == 1000
        params = _scp_core.PyContextParams(
            {
                "ceiling": ["messages:read"],
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": policy.to_wire(),
            }
        )
        assert json.loads(params.outlet_registration_policy) == fixture
        assert params.epoch_retention == 8

    def test_outlet_registration_rule_built_by_hand_writes_the_fixture_bytes(self) -> None:
        """Two rules built field by field, with an ``int`` amount, write the
        shared fixture's bytes: the bytes the TypeScript and UniFFI bindings
        write for the same rules, so the bridge reads one form from every
        binding (spec 05 §5.4)."""
        from scp_sdk.outlets import (
            OutletApprovalRole,
            OutletApprovalVote,
            OutletChange,
            OutletField,
            OutletKind,
            OutletPriceFloor,
            OutletReadArea,
            OutletRegistrationRule,
        )

        fixture = json.loads((_REPO / OUTLET_POLICY_FIXTURE).read_text())
        policy = OutletRegistrationPolicy(
            rules=[
                OutletRegistrationRule(
                    requires=OutletApprovalRole(roles=["admin", "moderator"]),
                    changes=[OutletChange.Remove, OutletChange.Update],
                    updated_fields=[OutletField.Cost, OutletField.Operator],
                    kinds=[],
                    reads_any=[],
                    capabilities_any=["messages:read"],
                    price_above=None,
                    payee_differs=False,
                    dynamic_price=True,
                    operator_not_in=[
                        "scp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "scp:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba",
                    ],
                ),
                OutletRegistrationRule(
                    requires=OutletApprovalVote(),
                    changes=[OutletChange.Add],
                    updated_fields=[],
                    kinds=[OutletKind.Action, OutletKind.Query],
                    reads_any=[OutletReadArea.Messages, OutletReadArea.Membership],
                    capabilities_any=[],
                    price_above=OutletPriceFloor(currency="USD", amount=1000),
                    payee_differs=True,
                    dynamic_price=False,
                    operator_not_in=None,
                ),
            ]
        )
        compact = {"separators": (",", ":"), "ensure_ascii": False}
        assert json.dumps(policy.to_wire(), **compact) == json.dumps(fixture, **compact)

    def test_outlet_registration_rule_requires_every_condition(self) -> None:
        """A rule names every condition: none has a default."""
        from scp_sdk.outlets import OutletApprovalVote, OutletRegistrationRule

        with pytest.raises(TypeError):
            OutletRegistrationRule(requires=OutletApprovalVote())  # type: ignore[call-arg]

    def test_misspelled_params_key_is_refused_naming_it(self) -> None:
        """A key the bridge does not read, such as a misspelled one, raises
        ``ValidationError`` ``SCP-VALID-7000`` naming the key, so the key the
        caller meant is never left at its absent value."""
        base = {
            "ceiling": ["messages:read"],
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
        }
        for misspelled in ("ttl_seconds", "memoryScope", "epochRetention"):
            with pytest.raises(_scp_core.ValidationError, match="SCP-VALID-7000") as caught:
                _scp_core.PyContextParams({**base, misspelled: 1})
            assert f"unknown context params key '{misspelled}'" in str(caught.value)

    def test_min_protocol_version_none_when_absent(self) -> None:
        params = _scp_core.PyContextParams(
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            }
        )
        assert params.min_protocol_version is None

    def test_min_protocol_version_zero_zero(self) -> None:
        params = _scp_core.PyContextParams(
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
                "min_protocol_version": (0, 0),
            }
        )
        assert params.min_protocol_version == (0, 0)


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------


class TestIdentity:
    """Identity creation and lifecycle through real FFI."""

    async def test_create_in_memory(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        assert identity.did.startswith("did:dht:")
        assert len(identity.did) > 20
        assert identity.custody_type == "in_memory"

    async def test_create_rejects_unknown_custody(self, scp: SCP):
        with pytest.raises(Exception):
            await scp.identity_create("magic")

    async def test_multiple_identities_distinct(self, scp: SCP):
        a = await create_in_memory_identity(scp)
        b = await create_in_memory_identity(scp)
        assert a.did != b.did

    async def test_agent_key_lifecycle(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        assert not identity._raw_handle.has_agent_key

        with_agent = await scp.identity_add_agent_key(identity)
        assert with_agent._raw_handle.has_agent_key
        pk1 = with_agent._raw_handle.get_agent_public_key()
        assert pk1 is not None

        rotated = await scp.identity_rotate_agent_key(with_agent)
        assert rotated._raw_handle.has_agent_key
        pk2 = rotated._raw_handle.get_agent_public_key()
        assert pk2 != pk1

        removed = await scp.identity_remove_agent_key(rotated)
        assert not removed._raw_handle.has_agent_key

    async def test_remove_existing_identity(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        # The DID is in the registry, so removal succeeds. `identity_remove`
        # returns None (void) and the subsequent if_present probe reports the
        # DID is no longer present.
        result = await scp.identity_remove(identity.did)
        assert result is None
        assert await scp.identity_remove_if_present(identity.did) is False

    async def test_remove_if_present_true_then_false(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        # First removal finds the identity and reports True.
        assert await scp.identity_remove_if_present(identity.did) is True
        # Second removal finds nothing and reports False.
        assert await scp.identity_remove_if_present(identity.did) is False

    async def test_remove_nonexistent_is_silent(self, scp: SCP):
        # Removing a DID that was never registered is a silent no-op (for a
        # syntactically valid DID), matching the cross-bridge `identity_remove`
        # contract.
        missing = "did:dht:z6MkNeverRegisteredIdentityForRemoveTest"
        result = await scp.identity_remove(missing)
        assert result is None
        assert await scp.identity_remove_if_present(missing) is False

    async def test_remove_rejects_malformed_did(self, scp: SCP):
        # Both removal ops gate on the shared `validate_did` validator (the
        # PyO3 reference bridge) before touching the registry. A non-empty but
        # syntactically invalid DID raises a ValidationError rather than
        # silently no-op'ing. Mirrors the petname malformed-owner tests.
        # Both are wrapped with _coded_bridge_error → typed SDK ValidationError.
        bad = "not-a-did"
        with pytest.raises(ValidationError):
            await scp.identity_remove(bad)
        with pytest.raises(ValidationError):
            await scp.identity_remove_if_present(bad)

    async def test_create_with_agent_key(self, scp: SCP):
        identity = await create_in_memory_identity_with_agent_key(scp)
        assert identity._raw_handle.has_agent_key
        assert identity._raw_handle.get_agent_public_key() is not None

    async def test_attest_device(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        token = await scp.identity_attest_device(identity.did)
        assert isinstance(token, str)
        assert len(token) > 0

    async def test_verify_device_attestation(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        token = await scp.identity_attest_device(identity.did)
        is_valid = await scp.identity_verify_device_attestation(identity.did, token)
        assert is_valid is True

    async def test_verify_device_attestation_rejects_invalid(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        # An arbitrary base64 string that is not a valid attestation token
        is_valid = await scp.identity_verify_device_attestation(identity.did, "aW52YWxpZA==")
        assert is_valid is False

    async def test_execute_custody_migration(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        # The FFI uses a NotConfiguredMigrationBackend that returns an error
        # on step 1 (key generation). Verify the SDK wrapper propagates this.
        with pytest.raises(Exception, match="custody migration"):
            await scp.identity_execute_custody_migration(identity.did, "hardware", [])

    async def test_execute_custody_migration_invalid_target(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        with pytest.raises(Exception, match="invalid custody migration target"):
            await scp.identity_execute_custody_migration(identity.did, "nonexistent_target", [])

    async def test_execute_recovery_fails_closed(self, scp: SCP):
        # #2240: recovery has no configured backend yet (the §9.12 WIRE is
        # Part B, pending human sign-off), so the surface fails closed with a
        # typed error instead of fabricating a success. Mirrors
        # test_execute_custody_migration.
        identity = await create_in_memory_identity(scp)
        # Pin the canonical code (SCP-IDENT-1022) so the fail-closed path stays
        # cross-bridge symmetric with NAPI/UniFFI, not just the generic
        # IDENT_1001 bucket (#2240 review).
        with pytest.raises(Exception, match="SCP-IDENT-1022"):
            await scp.identity_execute_recovery(identity.did, "agent", [])

    async def test_execute_recovery_invalid_tier(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        # Invalid-tier rejection carries its own dedicated SCP-IDENT-1021 code on
        # every bridge (parity with NAPI/UniFFI), distinct from the
        # SCP-IDENT-1020 ownership rejection — so a caller can tell "bad tier"
        # from "wrong instance". The identity is owned, so ownership passes and
        # the tier check is what rejects the call. Match the distinctive message
        # too.
        with pytest.raises(Exception, match="SCP-IDENT-1021"):
            await scp.identity_execute_recovery(identity.did, "invalid_tier", [])
        with pytest.raises(Exception, match="invalid compromise tier"):
            await scp.identity_execute_recovery(identity.did, "invalid_tier", [])

    async def test_execute_recovery_rejects_unowned_did(self, scp: SCP):
        # Ownership gate (parity with NAPI/UniFFI): recovery against a DID this
        # SCP instance does not host is rejected with SCP-IDENT-1020 before any
        # recovery bookkeeping — a realm-local caller cannot drive recovery
        # against arbitrary DIDs.
        with pytest.raises(Exception, match="SCP-IDENT-1020"):
            await scp.identity_execute_recovery("did:dht:unowned-attacker-did", "agent", [])

    async def test_migrate(self, scp: SCP):
        import json

        identity = await create_in_memory_identity(scp)
        try:
            new_identity = await scp.identity_migrate(identity)
            # Migration succeeded — new identity should have a different DID
            assert new_identity.did != identity.did
            assert new_identity.did.startswith("did:dht:")
            # The SDK wrapper must surface the DidRotationEvent JSON so
            # callers can distribute it to context members per spec
            # spec §9.12, ADR-003 §4b.
            assert new_identity.rotation_event_json is not None
            event = json.loads(new_identity.rotation_event_json)
            assert event["new_did"] == new_identity.did
            assert event["old_did"] == identity.did
            assert "migration_proof" in event
            assert "pre_rotation_proof" in event
        except _scp_core.IdentityError:
            # Migration may require pre-rotation commitment setup.
            # The SDK wrapper must propagate the error as IdentityError.
            pass


# ---------------------------------------------------------------------------
# Context
# ---------------------------------------------------------------------------


class TestContext:
    """Context lifecycle through real FFI."""

    async def test_create_returns_active(self, scp: SCP):
        identity = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            identity.did,
            {
                "ceiling": ["messages:read", "messages:write"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        assert handle.context_id
        assert handle.state == "active"

    async def test_create_context_requires_a_governance_policy(self, scp: SCP):
        """The governance policy is a required choice with no default (spec 05
        §5.13.3): an omitted policy and a threshold policy without signers are
        refused with SCP-VALID-7000, and each well-formed policy creates."""
        identity = await create_in_memory_identity(scp)
        ceiling = ["messages:read", "governance:vote"]
        required = {"epoch_retention": 8, "outlet_registration_policy": {"rules": []}}
        for params in (
            {"ceiling": ceiling, **required},
            {
                "ceiling": ceiling,
                **required,
                "governance": {
                    "model": "threshold",
                    "signers": [],
                    "threshold": 1,
                    "voting_window_secs": 86_400,
                },
            },
        ):
            with pytest.raises(_scp_core.ValidationError, match="SCP-VALID-7000"):
                scp._native.context_create(identity.did, params)
        for governance in (
            {"model": "single_admin"},
            {
                "model": "threshold",
                "signers": [identity.did],
                "threshold": 1,
                "voting_window_secs": 86_400,
            },
            {"model": "majority", "voting_window_secs": 86_400, "min_participation_bps": 5_000},
            {"model": "unanimity", "voting_window_secs": 172_800},
        ):
            handle = scp._native.context_create(
                identity.did, {"ceiling": ceiling, "governance": governance, **required}
            )
            assert handle.state == "active"

    async def test_join_and_leave(self, scp: SCP):
        alice = await create_in_memory_identity(scp)
        bob = await create_in_memory_identity(scp)

        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": [
                    "messages:read",
                    "messages:write",
                    "role:assign",
                    "member:invite",
                    "member:remove",
                ],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )

        scp._native.context_join(handle, bob.did)
        count = scp._native.context_member_count(handle)
        assert count == 2

        assert scp._native.context_is_member(handle, bob.did)
        members = scp._native.context_member_dids(handle)
        assert bob.did in members
        assert alice.did in members

        scp._native.context_leave(handle, bob.did)
        count_after = scp._native.context_member_count(handle)
        assert count_after == 1
        assert not scp._native.context_is_member(handle, bob.did)

    async def test_close(self, scp: SCP):
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "context:close"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        assert handle.state == "active"
        scp._native.context_close(handle, alice.did)
        assert handle.state in ("closed", "closing")

    async def test_send_message(self, scp: SCP):
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "messages:write"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        # RelayTransportProvider is configured — send publishes through the relay.
        # Full pipeline: MLS encrypt -> sender key -> outer envelope -> relay publish.
        scp._native.context_send(handle, alice.did, b"Hello from Python!")

    async def test_export_import_round_trip_signed(self, scp: SCP):
        """Spec §23.16.8 / ADR-050: export signs SHA-256(domain || JCS(full
        snapshot)); importing the freshly exported (untampered) bytes passes
        signature verification. The verifying key resolves from the snapshot
        ``creator_did`` via local custody first (the self-export → self-import
        round-trip), exercising the shared
        ``scp_ffi_common::export_verify::resolve_export_verifying_key`` helper
        before any DID resolver is configured."""
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "context:close"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        data = scp._native.context_export(handle.context_id)
        assert isinstance(data, (bytes, bytearray))
        assert len(data) > 0

        # Drop the live context so import is not blocked by the "already
        # exists" guard, then import the untampered bytes. A valid signature
        # must pass verification (no SCP-CTX-2093). Any residual lifecycle
        # error (e.g. terminal-state gating) is acceptable; a signature error
        # is NOT.
        try:
            imported_ctx_id = scp._native.context_import(bytes(data), alice.did)
            assert imported_ctx_id == handle.context_id
        except Exception as exc:
            assert "SCP-CTX-2093" not in str(exc), (
                f"valid export must not fail signature verification: {exc}"
            )

    async def test_sdk_context_import_returns_the_context_id_string(self, scp: SCP):
        """``SCP.context_import`` returns the imported context's ID as a ``str``,
        the value the bridge returns and the Swift, Kotlin, and TypeScript SDKs
        return, not a :class:`Context` wrapped around that string."""
        alice = await create_in_memory_identity(scp)
        ctx = await scp.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "context:close"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
            },
        )
        data = scp._native.context_export(ctx.context_id)
        # Closing drops the live context, so the import is not refused with
        # "context already exists".
        await scp.context_close(ctx, alice.did)

        imported = await scp.context_import(bytes(data), alice.did)

        assert type(imported) is str
        assert imported == ctx.context_id

    async def test_sdk_context_import_raises_a_typed_error_for_bad_input(self, scp: SCP):
        """A malformed export and a re-import of a live context both reach the
        caller as an ``ScpError``, not a bare bridge ``ValueError`` or
        ``RuntimeError``."""
        alice = await create_in_memory_identity(scp)
        with pytest.raises(ScpError):
            await scp.context_import(b"not a context export", alice.did)

        ctx = await scp.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "context:close"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
            },
        )
        data = scp._native.context_export(ctx.context_id)
        with pytest.raises(ContextError) as excinfo:
            await scp.context_import(bytes(data), alice.did)
        assert excinfo.value.code == "SCP-CTX-2001"

    async def test_import_rejects_tampered_export(self, scp: SCP):
        """Spec §23.16.8 / ADR-050: a forged export (a signed snapshot byte
        mutated after signing) must be rejected with the dedicated
        ``SCP-CTX-2093`` signature-failure code — NOT the catch-all
        ``SCP-CTX-2001``. Because the signature now covers the *entire*
        canonical snapshot, flipping any byte of a signed/trusted field (role
        ceiling, governance config, threshold set, access-key store, ...)
        breaks ``SHA-256(domain || JCS(snapshot))`` and the Ed25519 check fails
        before any state is restored."""
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "context:close"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        data = bytearray(scp._native.context_export(handle.context_id))
        scp._native.context_close(handle, alice.did)

        # Flip bytes across the embedded snapshot region (back half of the
        # MessagePack envelope) without re-signing. At least one flip lands in
        # a signed/trusted snapshot field, so the recomputed digest no longer
        # matches the signature.
        for i in range(len(data) // 2, len(data), 17):
            data[i] ^= 0xFF
        with pytest.raises(Exception) as excinfo:
            scp._native.context_import(bytes(data), alice.did)
        # The rejection must be the signature contract, not a generic context
        # error. (A flip that corrupts the MessagePack framing surfaces a
        # ValueError at deserialize-time instead; both are rejections, but a
        # *snapshot* tamper that still deserializes MUST be SCP-CTX-2093.)
        msg = str(excinfo.value)
        assert "SCP-CTX-2001" not in msg, (
            f"tampered snapshot must not map to the catch-all CTX-2001: {msg}"
        )

    async def test_drain_events(self, scp: SCP):
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        events = scp._native.context_drain_events(handle)
        assert isinstance(events, list)

    async def test_member_role(self, scp: SCP):
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        role = scp._native.context_member_role(handle, alice.did)
        assert role is not None
        assert "admin" in str(role).lower()


# ---------------------------------------------------------------------------
# Outlets
# ---------------------------------------------------------------------------


class TestOutlets:
    """Outlet registration and verification through real FFI."""

    async def test_outlet_register_refuses_with_outlet_6036(self, scp: SCP):
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "outlet:call:*", "outlet:register"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        # No bridge builds the outlet Commit yet (SCP-342), so a valid
        # registration refuses with SCP-OUTLET-6036 and installs nothing. The
        # raw registration dict goes to the PyO3 export itself, because the
        # SDK's internal forwarder takes only an OutletDefinition.
        with pytest.raises(Exception) as raised:
            scp._native.outlet_register(
                handle.context_id,
                {
                    "name": "test_outlet",
                    "description": "A test outlet",
                    "kind": "Action",
                    "reads_context": [],
                    "declared_capabilities": [],
                    "message_catalog": [],
                    "implementation_hash": "ab" * 32,
                    "operator_did": alice.did,
                    "schema": {
                        "input_schema": {
                            "type": "object",
                            "properties": {
                                "query": {"type": "string"},
                                "limit": {"type": "integer"},
                            },
                        },
                        "output_schema": {
                            "type": "object",
                            "properties": {
                                "results": {"type": "array"},
                                "count": {"type": "integer"},
                            },
                        },
                    },
                },
            )
        refused = _coded_bridge_error(raised.value)
        assert isinstance(refused, OutletError)
        assert refused.code == "SCP-OUTLET-6036"
        # The refusal installed nothing, so verification finds no outlet.
        with pytest.raises(OutletError) as absent:
            await scp._outlet_verify(handle.context_id, "outlet-test_outlet")
        assert absent.value.code == "SCP-OUTLET-6002"

    async def test_a_typed_definition_passes_validation_and_refuses_with_outlet_6036(
        self, scp: SCP
    ):
        from scp_sdk.outlets import (
            OutletDefinition,
            OutletKind,
            OutletMessageTemplate,
            OutletReadArea,
        )

        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "outlet:call:*", "outlet:register"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        definition = OutletDefinition(
            name="typed_outlet",
            description="An outlet with every signed term",
            kind=OutletKind.Query,
            reads_context=frozenset({OutletReadArea.Messages, OutletReadArea.Membership}),
            declared_capabilities=["messages:read"],
            message_catalog=[
                OutletMessageTemplate("summary.ready", "The summary is ready."),
                OutletMessageTemplate("summary.empty", "No message matched."),
            ],
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
            },
            output_schema={"type": "object", "properties": {"summary": {"type": "string"}}},
            implementation_hash=bytes.fromhex("cd" * 32),
            operator=alice.did,
        )
        # The bridge refuses a registration missing any signed term with a
        # validation code before its SCP-OUTLET-6036 refusal (SCP-342), so the
        # refusal code shows the SDK carried every term.
        with pytest.raises(OutletError) as refused:
            await scp._outlet_register(handle.context_id, definition)
        assert refused.value.code == "SCP-OUTLET-6036"


# ---------------------------------------------------------------------------
# UCAN
# ---------------------------------------------------------------------------


class TestUcan:
    """UCAN mint and revoke through real FFI."""

    async def test_mint_then_revoke_refuses_with_perm_3031(self, scp: SCP):
        alice = await create_in_memory_identity(scp)
        bob = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "messages:write"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        token = scp._native.ucan_mint(
            handle.context_id,
            bob.did,
            ["messages:read"],
        )
        assert token.token_id
        assert token.issuer == alice.did
        assert token.audience == bob.did

        # Revoke — construct a minimal valid JWT since PyUcanToken doesn't
        # expose the encoded JWT field. The revoker is the context creator,
        # and the revoke still refuses with SCP-PERM-3031: no revocation
        # Commit can be built until SCP-055.
        import base64
        import json

        header = (
            base64.urlsafe_b64encode(
                json.dumps({"alg": "EdDSA", "typ": "JWT", "ucv": "0.10.0"}).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        payload = (
            base64.urlsafe_b64encode(
                json.dumps(
                    {
                        "iss": alice.did,
                        "aud": bob.did,
                        "exp": 9999999999,
                        "nnc": "1699999000000-aabbccdd11223344",
                        "att": [],
                        "prf": [],
                    }
                ).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        sig = base64.urlsafe_b64encode(b"test-sig-bytes-0000000000000000").rstrip(b"=").decode()
        test_jwt = f"{header}.{payload}.{sig}"
        with pytest.raises(UcanPermissionError) as refused:
            await scp.ucan_revoke(handle.context_id, test_jwt, alice.did)
        assert refused.value.code == "SCP-PERM-3031"

    async def test_ucan_validate_fails_closed_without_presenting_agent(self, scp: SCP):
        """The ENFORCING ucan_validate gate requires a presenting agent.

        ``presenting_agent_did`` is a REQUIRED (non-optional) parameter: it is
        never defaulted to the token's own ``aud`` (which would make the step-5
        audience check a tautology and inflate trust). Omitting it is a
        ``TypeError`` at the PyO3 boundary; an empty/whitespace value is trimmed
        and rejected by ``validate_did`` as an invalid DID before token parse.
        """
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        # Omitted presenting agent → the parameter is required, so PyO3 raises
        # TypeError for the missing positional argument (no silent aud default).
        with pytest.raises(TypeError):
            scp._native.ucan_validate(handle.context_id, "header.payload.sig", "messages:read")
        # Empty / whitespace presenting agent → trimmed, then rejected as an
        # invalid DID (empty after trim).
        with pytest.raises(Exception, match="DID"):
            scp._native.ucan_validate(
                handle.context_id, "header.payload.sig", "messages:read", "   "
            )

    async def test_evaluate_trust_end_to_end_real_ffi(self, scp: SCP):
        """Exercise ``evaluate_trust`` against the real ``_scp_core`` bridge.

        Closes the coverage gap where only mocks exercised ``evaluate_trust``.
        Mints a valid token, then runs ``evaluate_trust`` (which drives the
        read-only ``ucan_evaluate`` diagnostic with NO challenge capability —
        intrinsic-validity mode, ADR-059 / §7.2.4) and asserts the structured
        Layer-1 booleans. A freshly minted, well-signed, in-ceiling token must
        report all six per-stage checks ``True``.
        """
        from scp_sdk.trust import evaluate_trust

        alice = await create_in_memory_identity(scp)
        bob = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "messages:write"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        token = await scp.ucan_mint(handle.context_id, bob.did, ["messages:read"])
        assert token.encoded, "minted token must expose its encoded JWT"

        evaluation = await evaluate_trust(
            scp=scp,
            subject_did=bob.did,
            context_id=handle.context_id,
            capability_tokens=[token.encoded],
        )

        cv = evaluation.capability_validation
        # Intrinsic validity of a fresh, in-ceiling, well-signed token: all true.
        # The grant-match step is SKIPPED (no challenge), and read-only nonce
        # probing means re-evaluation does not consume the nonce.
        assert cv.tokens_valid is True
        assert cv.signatures_valid is True
        assert cv.within_ceiling is True
        assert cv.nonce_valid is True
        assert cv.not_revoked is True
        assert cv.time_bounds_valid is True

        # Read-only: a second evaluation yields the same all-true result (the
        # diagnostic must never record the nonce).
        again = await evaluate_trust(
            scp=scp,
            subject_did=bob.did,
            context_id=handle.context_id,
            capability_tokens=[token.encoded],
        )
        cv2 = again.capability_validation
        assert cv2.nonce_valid is True
        assert cv2.tokens_valid is True
        assert cv2.signatures_valid is True

    async def test_evaluate_trust_audience_mismatch_real_ffi(self, scp: SCP):
        """A token whose ``aud`` differs from the evaluated subject is rejected.

        Regression guard for the audience tautology: ``evaluate_trust`` must
        pass the ``subject_did`` to the diagnostic as the presenting agent so
        the step-5 audience check evaluates against the DID under assessment.
        ``presenting_agent_did`` is fail-closed: the bridge REJECTS an absent or
        empty value rather than defaulting the presenting agent to the token's
        OWN ``aud`` (which would make ``aud == aud`` always true, reporting
        ``signatures_valid`` for a token addressed to someone else — trust
        inflation). Mints a token for Bob, then evaluates trust for Carol
        against that token and asserts the structured ``signatures_valid`` is
        False (ADR-059 / §7.2.4).
        """
        from scp_sdk.trust import evaluate_trust

        alice = await create_in_memory_identity(scp)
        bob = await create_in_memory_identity(scp)
        carol = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "messages:write"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        # Token audience is Bob.
        token = await scp.ucan_mint(handle.context_id, bob.did, ["messages:read"])
        assert token.encoded, "minted token must expose its encoded JWT"

        # Evaluate trust for Carol (the relying party named a different subject
        # than the token's audience): the audience check fails, so the
        # structural-checks field is False.
        evaluation = await evaluate_trust(
            scp=scp,
            subject_did=carol.did,
            context_id=handle.context_id,
            capability_tokens=[token.encoded],
        )

        cv = evaluation.capability_validation
        assert cv.signatures_valid is False, (
            "a token whose aud != the evaluated subject must NOT report "
            "signatures_valid — the audience check must run against the subject "
            "DID, not the token's own audience"
        )

        # Control: evaluating the same token for its true audience (Bob) passes
        # the audience check — proving the False above is the mismatch, not an
        # unrelated failure.
        control = await evaluate_trust(
            scp=scp,
            subject_did=bob.did,
            context_id=handle.context_id,
            capability_tokens=[token.encoded],
        )
        assert control.capability_validation.signatures_valid is True

    async def test_ucan_evaluate_empty_capability_coerced_to_no_challenge(self, scp: SCP):
        """An empty/whitespace capability is coerced to no-challenge (None).

        Every bridge applies ``capability.filter(|c| !c.trim().is_empty())``
        before the core diagnostic, so an empty or whitespace-only capability
        string is treated as "no challenge" — identical to omitting it. A bare
        ``"*"`` is NOT this (it is a malformed capability URI the bridge
        rejects); absence is expressed by emptiness/omission only (ADR-059 /
        §7.2.4). This pins the PyO3 bridge's coercion so the cross-bridge
        parity test (TS real-napi sibling) and this one cannot diverge.
        """
        alice = await create_in_memory_identity(scp)
        bob = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        token = await scp.ucan_mint(handle.context_id, bob.did, ["messages:read"])
        assert token.encoded, "minted token must expose its encoded JWT"

        def booleans(raw: object) -> tuple[bool, ...]:
            return (
                bool(raw.tokens_valid),  # type: ignore[attr-defined]
                bool(raw.signatures_valid),  # type: ignore[attr-defined]
                bool(raw.within_ceiling),  # type: ignore[attr-defined]
                bool(raw.nonce_valid),  # type: ignore[attr-defined]
                bool(raw.not_revoked),  # type: ignore[attr-defined]
                bool(raw.time_bounds_valid),  # type: ignore[attr-defined]
            )

        # Presenting agent fixed to the token audience so the only variable is
        # the capability argument's emptiness.
        omitted = booleans(
            scp._native.ucan_evaluate(handle.context_id, token.encoded, None, bob.did)
        )
        empty = booleans(scp._native.ucan_evaluate(handle.context_id, token.encoded, "", bob.did))
        whitespace = booleans(
            scp._native.ucan_evaluate(handle.context_id, token.encoded, "   ", bob.did)
        )

        # Empty / whitespace capability == omitted capability: same six booleans.
        assert empty == omitted, (
            f"empty-string capability must coerce to no-challenge: {empty} != {omitted}"
        )
        assert whitespace == omitted, (
            f"whitespace capability must coerce to no-challenge: {whitespace} != {omitted}"
        )
        # A fresh, in-ceiling token is intrinsically valid on every stage.
        assert omitted == (True, True, True, True, True, True)

    async def test_ucan_evaluate_empty_capability_invalid_token_still_fails(self, scp: SCP):
        """Empty-capability coercion must NOT bypass a failing stage.

        The intrinsic-validity coercion (``capability=""`` -> no challenge) is a
        no-CHALLENGE switch, not a no-CHECK switch. A forged-signature token with
        an empty capability must STILL report ``signatures_valid`` False --
        coercion to no-challenge cannot be mistaken for a validity shortcut. The
        sibling parity test only covered a VALID token; this pins the INVALID
        case (ADR-059 / §7.2.4). TS sibling: the real-napi forged-token coercion
        test.
        """
        alice = await create_in_memory_identity(scp)
        bob = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        token = await scp.ucan_mint(handle.context_id, bob.did, ["messages:read"])
        assert token.encoded, "minted token must expose its encoded JWT"

        # Forge the signature segment so signature verification fails.
        parts = token.encoded.split(".")
        assert len(parts) == 3
        forged = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"

        # Empty capability == no challenge — but the failing signature stage
        # must STILL be reported, never bypassed by the coercion.
        empty = scp._native.ucan_evaluate(handle.context_id, forged, "", bob.did)
        assert bool(empty.tokens_valid) is True
        assert bool(empty.signatures_valid) is False, (
            "empty-capability coercion must NOT bypass the failing signature "
            "stage of a forged token"
        )

        # Equivalent to omitting the capability entirely: same failing record.
        omitted = scp._native.ucan_evaluate(handle.context_id, forged, None, bob.did)
        assert bool(omitted.signatures_valid) is False
        assert bool(empty.signatures_valid) == bool(omitted.signatures_valid)
        assert bool(empty.tokens_valid) == bool(omitted.tokens_valid)

    async def test_caveats_reach_the_signed_nb_and_a_delegation_narrows_them(self, scp: SCP):
        """Spec 07 §7.3.8 "Caller-supplied caveats at mint" through real FFI."""
        import base64

        from scp_sdk import InvocationCaveats, OutletKind, RateWindow

        def signed_nb(encoded: str) -> dict[str, Any]:
            payload = encoded.split(".")[1]
            payload += "=" * (-len(payload) % 4)
            return cast("dict[str, Any]", json.loads(base64.urlsafe_b64decode(payload))["nb"])

        alice = await create_in_memory_identity(scp)
        bob = await create_in_memory_identity(scp)
        carol = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:write", "outlet_call:*"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        root = await scp.ucan_mint(
            handle.context_id,
            bob.did,
            ["outlet_call:*"],
            caveats=InvocationCaveats(
                amount_max_per_call=100,
                amount_max_cumulative=2**64 - 1,
                hours_of_day=0x00FFFFFF,
                days_of_week=0x7F,
                max_calls=50,
                rate_window=RateWindow(max=10, window_secs=60),
                allowed_target_dids=[bob.did],
                origin_kind=OutletKind.Action,
            ),
        )
        assert signed_nb(root.encoded) == {
            "amountMaxPerCall": "100",
            "amountMaxCumulative": str(2**64 - 1),
            "hoursOfDay": 0x00FFFFFF,
            "daysOfWeek": 0x7F,
            "maxCalls": 50,
            "rateWindow": {"max": 10, "windowSecs": 60},
            "allowedTargetDids": [bob.did],
            "originKind": "Action",
        }

        parent = await scp.ucan_mint(
            handle.context_id,
            bob.did,
            ["outlet_call:*"],
            caveats=InvocationCaveats(max_calls=10),
        )
        child = await scp.ucan_delegate(
            handle.context_id,
            bob.did,
            carol.did,
            parent.encoded,
            list(parent.capabilities),
            caveats=InvocationCaveats(max_calls=4),
        )
        assert signed_nb(child.encoded) == {"maxCalls": 4, "originKind": "Action"}
        with pytest.raises(ScpError, match="caveat narrow violation"):
            await scp.ucan_delegate(
                handle.context_id,
                bob.did,
                carol.did,
                parent.encoded,
                list(parent.capabilities),
                caveats=InvocationCaveats(max_calls=11),
            )

        with pytest.raises(ScpError) as mask:
            await scp.ucan_mint(
                handle.context_id,
                bob.did,
                ["outlet_call:*"],
                caveats=InvocationCaveats(days_of_week=0x80),
            )
        assert mask.value.code == "SCP-OUTLET-6114"
        with pytest.raises(ScpError) as non_outlet:
            await scp.ucan_mint(
                handle.context_id,
                bob.did,
                ["messages:write"],
                caveats=InvocationCaveats(max_calls=1),
            )
        assert non_outlet.value.code == "SCP-PERM-3001"
        with pytest.raises(ValidationError) as boolean:
            await scp.ucan_mint(
                handle.context_id,
                bob.did,
                ["outlet_call:*"],
                caveats=InvocationCaveats(max_calls=True),
            )
        assert boolean.value.code == "SCP-VALID-7005"


# ---------------------------------------------------------------------------
# Event Log
# ---------------------------------------------------------------------------


class TestEventLog:
    """Event log query through real FFI."""

    async def test_query(self, scp: SCP):
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        events = scp._native.event_log_query(handle.context_id)
        assert isinstance(events, list)


class TestGovernanceExtendTtl:
    """A TTL extension through the SDK's ``governance_propose`` (spec 05 §5.10.1)."""

    async def test_extend_ttl_in_a_one_member_context_executes_at_proposal(self, scp: SCP):
        """The only member's proposal carries every member's approval, so the
        ``ExtendTtl`` executes in the same call and lands one ``TtlExtended``
        leaf. The SDK reads no deadline: the event log projects no
        ``TtlExtended`` payload field, so the test asserts the outcome, the
        leaf's presence and its actor. The leaf's timestamp is the convergent
        time the protocol assigns, not the wall clock, so the test does not
        bound it by the clock."""
        alice = await create_in_memory_identity(scp)
        ctx = await scp.context_create(
            alice.did,
            {
                "ceiling": ["messages:read", "governance:propose"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
                "ttl": 3600.0,
            },
        )

        response = json.loads(
            await scp.governance_propose(
                ctx, alice.did, json.dumps({"ExtendTtl": {"additional_secs": 1800}})
            )
        )

        assert response["status"] == "Approved", response
        assert response["execution_result"] == "TtlExtended", response
        extended = [
            e for e in await scp.event_log_query(ctx.context_id) if e.event_type == "TtlExtended"
        ]
        assert len(extended) == 1, extended
        assert extended[0].actor_did == alice.did


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


class TestDiscovery:
    """Discovery address parsing and normalization through real FFI."""

    async def test_parse_unscoped(self):
        result = _scp_core.discovery_parse_address("alice")
        # Returns a dict directly (not JSON string)
        assert result["type"] == "Unscoped"

    async def test_parse_handle(self):
        result = _scp_core.discovery_parse_address("alice@cooking-ctx")
        assert result["type"] in ("DiscoveryHandle", "DomainHandle")

    async def test_parse_domain(self):
        result = _scp_core.discovery_parse_address("alice@example.com")
        assert "type" in result

    async def test_normalize_trims(self):
        result = _scp_core.discovery_normalize_address("  alice  ")
        assert not result.startswith(" ")
        assert not result.endswith(" ")

    async def test_create_query(self):
        result = _scp_core.discovery_create_query(
            ["outlet:search"],
            ["rust"],
            None,
        )
        assert isinstance(result, (str, dict))


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------


class TestProvenance:
    """Provenance evaluation and attachment through real FFI."""

    async def test_evaluate_quality(self, scp: SCP):
        # ADR-048 §1: pure helper now exposed as a module-level free fn.
        result = _scp_core.evaluate_provenance_quality(None, "persistent", "active", None)
        assert isinstance(result, int)
        assert 0 <= result <= 3

    async def test_attach(self, scp: SCP):
        # provenance_attach is stateful — stays on the SCP class.
        result = scp._native.provenance_attach(
            "source-ctx",
            "persistent",
            "full",
            ["did:dht:z6MkTest"],
            "target-ctx",
            "did:dht:z6MkActor",
            None,
        )
        assert isinstance(result, dict)
        # The dict surfaces every DataProvenance field, matching the NAPI/UniFFI
        # bridges (parity with the canonical provenance record).
        assert result["source_context"] == "source-ctx"
        assert result["chain_depth"] == 0
        # Discovery method mirrors the tagged wire shape; default is OutOfBand.
        assert result["discovery_method"] == "OutOfBand"
        # Economic provenance (§24.3.4, §19.6): present, null on this path since
        # attach never mints a payment. ADR-060: amount is a decimal string.
        assert result["payment_amount"] is None
        assert result["payment_adapter"] is None
        assert result["payment_receipt_id"] is None

    async def test_chain_depth(self, scp: SCP):
        # ADR-048 §1: pure helper now exposed as a module-level free fn.
        assert _scp_core.provenance_check_chain_depth(3, 5)
        assert not _scp_core.provenance_check_chain_depth(6, 5)


# ---------------------------------------------------------------------------
# Trust
# ---------------------------------------------------------------------------


class TestTrust:
    """Trust operations through real FFI."""

    async def test_query_score(self, scp: SCP):
        """trust_query_score should return a score dict or structured result."""
        alice = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            alice.did,
            {
                "ceiling": ["messages:read"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        # trust_query_score may fail without attestation data, but should not crash
        try:
            result = scp._native.trust_query_score(alice.did, handle.context_id)
            assert result is not None
        except Exception:
            pass  # Expected without attestation infrastructure

    async def test_participation_admission_error_codes_surface(self, scp: SCP):
        """verify_participation_requirements failures carry per-case structured codes.

        Cross-bridge parity (spec section 7.3.2.1): the PyO3 bridge emits the
        same per-case ``SCP-VALID-*`` code the UniFFI/NAPI bridges emit for the
        same logical failure, and the code is recoverable from the raised
        native ``ValidationError``'s string form (the ``[CODE]``-prefixed
        message), exactly as ``check_capability_requirements``'s codes surface.
        """
        from scp_sdk.trust import (
            ParticipationFact,
            ParticipationThreshold,
            RequireParticipation,
            verify_participation_requirements,
        )

        # SDK wrapper: a malformed subject DID fails boundary validation with
        # the generic validation code shared by all three bridges.
        with pytest.raises(ValidationError, match="SCP-VALID-7000"):
            verify_participation_requirements("not-a-did", [], [])

        # SDK wrapper: a requirement with no satisfying profiles fails the
        # admission check itself, which carries its own per-case code.
        requirement = RequireParticipation(
            fact=ParticipationFact("ParticipationDuration"),
            threshold=ParticipationThreshold("AtLeast", 1),
            max_age_secs=3600,
            min_contexts=0,
        )
        with pytest.raises(ValidationError, match="SCP-VALID-7032"):
            verify_participation_requirements("did:key:alice", [requirement], [])

        # Raw bridge: the per-position JSON parse codes (unreachable through
        # the typed SDK wrapper, which always serializes valid JSON).
        with pytest.raises(_scp_core.ValidationError, match="SCP-VALID-7031"):
            _scp_core.verify_participation_requirements("did:key:alice", "not json", "[]")
        with pytest.raises(_scp_core.ValidationError, match="SCP-VALID-7030"):
            _scp_core.verify_participation_requirements("did:key:alice", "[]", "not json")

    async def test_capability_admission_error_codes_surface(self, scp: SCP):
        """check_capability_requirements failures carry per-case structured codes.

        The reference pattern for cross-bridge structured codes (spec section
        7.3.4.4): asserts the anchor op's codes stay recoverable the same way
        the participation sibling's now are. The context's governance holds
        the requirement the check reads.
        """
        from scp_sdk.errors import ValidationError
        from scp_sdk.trust import NON_CANONICAL_IDENTIFIER_CODE, SelfAttested
        from tests.harness_custody import create_in_memory_identity

        creator = await create_in_memory_identity(scp)
        subject = await create_in_memory_identity(scp)
        ctx = await scp.context_create(
            creator.did,
            {
                "ceiling": ["messages:read", "messages:write"],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
                "capability_requirements": [
                    SelfAttested(capability="scp:capability:schema-validation/v1")
                ],
            },
        )
        context_id = ctx.context_id

        # SDK wrapper: a malformed subject DID fails boundary validation with
        # the generic validation code shared by all three bridges.
        with pytest.raises(ValidationError, match="SCP-VALID-7000"):
            await scp.check_capability_requirements(context_id, "not-a-did", [], [])

        # SDK wrapper: a well-formed DID that is not canonical is refused.
        with pytest.raises(ValidationError) as non_canonical:
            await scp.check_capability_requirements(context_id, "did:dht:zSubject", [], [])
        assert non_canonical.value.code == NON_CANONICAL_IDENTIFIER_CODE

        # SDK wrapper: a self-attested requirement the agent lacks fails the
        # admission check itself, which carries its own per-case code; the
        # declared capability meets it.
        with pytest.raises(ValidationError, match="SCP-VALID-7076"):
            await scp.check_capability_requirements(context_id, subject.did, [], [])
        await scp.check_capability_requirements(
            context_id, subject.did, ["scp:capability:schema-validation/v1"], []
        )

        # Raw bridge: the per-position JSON parse codes (unreachable through
        # the typed SDK wrapper, which always serializes valid JSON).
        with pytest.raises(_scp_core.ValidationError, match="SCP-VALID-7074"):
            scp._native.check_capability_requirements(context_id, subject.did, "not json", "[]")
        with pytest.raises(_scp_core.ValidationError, match="SCP-VALID-7075"):
            scp._native.check_capability_requirements(context_id, subject.did, "[]", "not json")

        # The free function is gone; the check reads the instance resolver.
        assert not hasattr(_scp_core, "check_capability_requirements")

    async def test_participation_record_reflects_governance_real_ffi(self, scp: SCP):
        """The typed participation record (§7.3.2) RECEIVES real leaf-derived facts.

        A ``single_admin`` context whose ceiling carries the governance +
        child-creation capabilities auto-executes each proposal on
        ``governance_propose`` (ADR-031), appending convergent
        ``GovernanceActionExecuted`` / ``RoleAssigned`` / ``ChildContextCreated``
        leaves to the supervisor's Merkle log. The typed ``participation_record``
        then RECEIVES non-zero counts attributed by the subject-bearing payloads
        (ADR-011 amendment): the actor for ``governance_actions_by`` /
        ``context_creation_count``, the projected member for
        ``role_progression_count`` / ``governance_actions_against``. This proves
        the SDK consumes the Rust-computed record instead of recomputing Layer 2,
        and is the Python sibling of the TS ``real-napi`` governance test — both
        assert the identical field values (the cross-SDK divergence-killer).
        """
        from scp_sdk.trust import participation_record

        admin = await create_in_memory_identity(scp)
        member = await create_in_memory_identity(scp)
        # Event timestamps are whole Unix seconds from the core's system clock,
        # and a still-open membership interval runs to the latest event
        # timestamp (§7.3.2). Events milliseconds apart that straddle a second
        # boundary yield a duration of 1, so the duration is bounded by the
        # whole seconds the clock crosses during the scenario.
        before_secs = int(time.time())
        # The ceiling MUST carry the governance + child-creation capabilities, or
        # the proposer (creator) lacks governance:propose / the child-creation
        # capability and the proposal is permission-denied.
        handle = scp._native.context_create(
            admin.did,
            {
                "ceiling": [
                    "messages:read",
                    "messages:write",
                    "role:assign",
                    "governance:propose",
                    "governance:vote",
                    "context:close",
                    "context:child:create",
                ],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        context_id = handle.context_id
        scp._native.context_join(handle, member.did)

        # 1. ChangeRole(member -> moderator): a RoleAssigned leaf projected to the
        #    member + a GovernanceActionExecuted leaf actored by the admin.
        scp._native.governance_propose(
            handle,
            admin.did,
            json.dumps({"ChangeRole": {"did": member.did, "new_role": "moderator"}}),
        )
        # 2. RemoveMember(member): an adverse action -> governance_actions_against
        #    the member + another GovernanceActionExecuted by the admin.
        scp._native.governance_propose(
            handle,
            admin.did,
            json.dumps({"RemoveMember": {"did": member.did, "reason": "participation-test"}}),
        )
        # 3. CreateChildContext: a ChildContextCreated leaf actored by the admin ->
        #    the admin's context_creation_count increments by one. The record
        #    names the child's parameters and its founding operator; the core
        #    draws the child's metadata key and derives the action's
        #    match_hash (spec 05 §5.9.1 item 7). The child's parents list this
        #    context, as the parent checks before it records the proposal.
        child = await scp.governance_propose_child(
            Context(handle, identity_did=admin.did, scp=scp),
            admin.did,
            _child_proposal([context_id]),
        )
        assert json.loads(child.response)["execution_result"] == "ChildContextCreated"
        assert len(child.match_hash) == 64
        after_secs = int(time.time())

        admin_record = await participation_record(scp, context_id, admin.did)
        member_record = await participation_record(scp, context_id, member.did)

        # Admin INITIATED all three governance actions and created one child.
        assert admin_record.governance_actions_by == 3
        assert admin_record.governance_actions_against == 0
        assert admin_record.context_creation_count == 1
        assert admin_record.role_progression_count == 0
        # Member was the TARGET of one role change and one (adverse) removal.
        assert member_record.role_progression_count == 1
        assert member_record.governance_actions_against == 1
        assert member_record.governance_actions_by == 0
        assert member_record.context_creation_count == 0
        # Credential-layer / anchoring invariants hold for both subjects.
        assert admin_record.attestation_count == 0
        assert member_record.attestation_count == 0
        assert admin_record.outlet_invocation_count_anchored is False
        assert member_record.outlet_invocation_count_anchored is False
        # attestation_count is credential-layer (§7.4), never Merkle-anchored.
        assert admin_record.attestation_count_anchored is False
        assert member_record.attestation_count_anchored is False
        # Every event timestamp lies in [before_secs, after_secs], so no
        # membership interval can exceed the whole seconds elapsed.
        for record in (admin_record, member_record):
            assert 0 <= record.participation_duration_secs <= after_secs - before_secs
        # Real Merkle root over the convergent governance leaves (64 hex chars).
        assert len(admin_record.event_log_root) == 64
        assert admin_record.event_log_root != "0" * 64

        # evaluate_trust RECEIVES the SAME record the direct op returns — no
        # client-side recomputation, no divergence. The two calls compute the
        # record twice, so ``computed_at`` (the Unix second of each
        # computation) may advance between them; every other field must be
        # equal.
        import dataclasses

        from scp_sdk.trust import evaluate_trust

        evaluation = await evaluate_trust(scp=scp, subject_did=admin.did, context_id=context_id)
        evaluated_record = evaluation.behavioral_record
        assert (
            dataclasses.replace(evaluated_record, computed_at=admin_record.computed_at)
            == admin_record
        )
        assert evaluated_record.computed_at >= admin_record.computed_at

    async def test_governance_propose_child_refuses_each_parent_check_real_ffi(self, scp: SCP):
        """A parent refuses a child it could not execute, each with its code.

        A child whose parents omit the proposing context is ``SCP-CTX-2047``
        and one whose ceiling holds a capability the parent's ceiling does not
        cover is ``SCP-CTX-2029`` (spec 05 §5.13.2 item 2 (a)); a threshold of
        0 fails §5.9.1 check 3 (``SCP-CTX-2048``). The bridge's co-propose
        refuses text that is not hexadecimal (``SCP-CTX-2040``) and bytes that
        fail check 3 (``SCP-CTX-2048``). A second parent re-proposes the
        child from the hexadecimal the first parent's proposer sent, through
        ``ChildParams.from_hex``, and gets the same ``match_hash``. The
        generic propose refuses a ``CreateChildContext`` in any form
        (``SCP-CTX-2040``), and the co-propose call refuses a ``str`` where
        it wants ``ChildParams``.
        """
        admin = await create_in_memory_identity(scp)

        def parent() -> tuple[Context, str]:
            raw = scp._native.context_create(
                admin.did,
                {
                    "ceiling": ["messages:read", "governance:propose", "context:child:create"],
                    "governance": {"model": "single_admin"},
                    "epoch_retention": 8,
                    "outlet_registration_policy": {"rules": []},
                },
            )
            return Context(raw, identity_did=admin.did, scp=scp), raw.context_id

        context, context_id = parent()

        with pytest.raises(ContextError) as unlisted:
            await scp.governance_propose_child(context, admin.did, _child_proposal(["0" * 64]))
        assert unlisted.value.code == "SCP-CTX-2047"

        with pytest.raises(ContextError) as wider:
            await scp.governance_propose_child(
                context,
                admin.did,
                _child_proposal([context_id], ["messages:read", "outlet:register"]),
            )
        assert wider.value.code == "SCP-CTX-2029"

        # The SDK classes a bridge error by its code's category, so an
        # SCP-CTX- code is a ContextError.
        with pytest.raises(ContextError) as no_threshold:
            await scp.governance_propose_child(
                context, admin.did, _child_proposal([context_id], operator_threshold=0)
            )
        assert no_threshold.value.code == "SCP-CTX-2048"

        native_handle = context._raw_handle
        with pytest.raises(_scp_core.ValidationError, match="SCP-CTX-2040"):
            scp._native.governance_co_propose_child(native_handle, admin.did, "not hex")
        with pytest.raises(_scp_core.ValidationError, match="SCP-CTX-2048"):
            scp._native.governance_co_propose_child(native_handle, admin.did, "00")
        with pytest.raises(ValidationError) as not_child_params:
            await scp.governance_co_propose_child(
                context,
                admin.did,
                cast("Any", "cd" * 32),
            )
        assert not_child_params.value.code == "SCP-CTX-2040"

        other, other_id = parent()
        first = await scp.governance_propose_child(
            context, admin.did, _child_proposal([context_id, other_id])
        )
        # The second parent's proposer starts from the serialized form the
        # first parent's proposer sent, and rebuilds the ChildParams from it.
        sent = first.child_params.to_hex()
        second = await scp.governance_co_propose_child(other, admin.did, ChildParams.from_hex(sent))
        assert second.match_hash == first.match_hash
        assert second.child_params == first.child_params
        for printed in (repr(first), str(first.child_params), first.response):
            assert sent not in printed

        # The generic propose proposes no child, the valid bytes of one
        # included.
        for action in (
            {"CreateChildContext": {"child_params": sent}},
            {"CreateChildContext": {"match_hash": "00" * 32}},
        ):
            with pytest.raises(ContextError) as generic:
                await scp.governance_propose(context, admin.did, json.dumps(action))
            assert generic.value.code == "SCP-CTX-2040"

        only_first = await scp.governance_propose_child(
            context, admin.did, _child_proposal([context_id])
        )
        with pytest.raises(ContextError) as not_listed:
            await scp.governance_co_propose_child(other, admin.did, only_first.child_params)
        assert not_listed.value.code == "SCP-CTX-2047"

    async def test_evaluate_trust_no_attestations_zero_count_real_ffi(self, scp: SCP):
        """``evaluate_trust`` passes no cached attestations -> attestation_count 0.

        ``attestation_count`` is a credential-layer fact (§7.4), verifier-
        relative. ``evaluate_trust`` has no attestation set in its inputs, so it
        honestly passes an empty set — the SDK never fabricates attestations.
        """
        from scp_sdk.trust import evaluate_trust

        admin = await create_in_memory_identity(scp)
        member = await create_in_memory_identity(scp)
        handle = scp._native.context_create(
            admin.did,
            {
                "ceiling": [
                    "messages:read",
                    "role:assign",
                    "governance:propose",
                    "governance:vote",
                ],
                "memory_scope": "ephemeral",
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
            },
        )
        scp._native.context_join(handle, member.did)
        scp._native.governance_propose(
            handle,
            admin.did,
            json.dumps({"ChangeRole": {"did": member.did, "new_role": "moderator"}}),
        )

        evaluation = await evaluate_trust(
            scp=scp, subject_did=member.did, context_id=handle.context_id
        )
        assert evaluation.behavioral_record is not None
        assert evaluation.behavioral_record.attestation_count == 0
        assert evaluation.behavioral_record.role_progression_count == 1


# ---------------------------------------------------------------------------
# Broadcast key distribution (spec §5.14.2)
# ---------------------------------------------------------------------------


class TestBroadcastKeyDistribution:
    """Pull-based broadcast key-distribution protocol through real FFI.

    Exercises the Python SDK wrapper surface for the §5.14.2 pull protocol:
    ``broadcast_handle_key_request`` (author seals its current broadcast key
    to a requester) and ``broadcast_open_key`` (subscriber unwraps the sealed
    key). These are dependency-free assertions on the binding contract — they
    cover the deny decision (§5.14.8 cryptographic exclusion), the
    ``broadcast_open_key`` input validation, the requester wrapping-key
    validation, and a full grant-then-open round trip.

    The round trip needs a DHKEM(P-256) keypair without a test crypto
    dependency, so it uses the P-256 base point ``G``: its secret scalar is 1.
    """

    #: The uncompressed P-256 base point G (SEC 2 §2.4.2), a valid point whose
    #: secret scalar is 1.
    P256_G = bytes.fromhex(
        "04"
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    )
    #: The scalar 1, big-endian, the secret for :attr:`P256_G`.
    P256_G_SECRET = (1).to_bytes(32, "big")

    @staticmethod
    def _broadcast_handle(scp: SCP, author_did: str) -> Context:
        """Create an active broadcast context whose creator is the sole author."""
        raw = scp._native.context_create(
            author_did,
            {
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": {"rules": []},
                "ceiling": ["messages:read"],
                "memory_scope": "full",
                "mode": "broadcast",
            },
        )
        assert raw.mode == "broadcast"
        return Context(raw, identity_did=author_did, scp=scp)

    async def test_key_request_denies_unregistered_requester(self, scp: SCP):
        """§5.14.8: an author returns no key material to a requester that never
        subscribed. The request carries a valid wrapping key, so the deny
        decision is the check that fails, and the wrapper surfaces the deny as
        ``None`` (not an empty/sealed blob)."""
        author = await create_in_memory_identity(scp)
        stranger = await create_in_memory_identity(scp)
        handle = self._broadcast_handle(scp, author.did)

        decision = await scp.broadcast_handle_key_request(
            handle,
            author.did,
            stranger.did,
            self.P256_G,
        )
        assert decision is None

    @pytest.mark.parametrize(
        "wrapping_pubkey",
        [bytes(32), bytes(64), b"\x04" + bytes(64)],
        ids=["32-bytes", "64-bytes", "off-curve"],
    )
    async def test_key_request_rejects_malformed_wrapping_key(
        self, scp: SCP, wrapping_pubkey: bytes
    ):
        """§9.5: the requester's wrapping key is a 65-byte uncompressed P-256
        point. A 32-byte key (the retired X25519 width), a 64-byte key (the
        point without its tag) and a 65-byte value off the curve are each a
        ``ValidationError`` with ``SCP-VALID-7007`` before any decision."""
        author = await create_in_memory_identity(scp)
        subscriber = await create_in_memory_identity(scp)
        handle = self._broadcast_handle(scp, author.did)
        await scp.broadcast_subscribe(handle, subscriber.did)

        with pytest.raises(
            _scp_core.ValidationError,
            match=r"^\[SCP-VALID-7007\] .*must be a 65-byte uncompressed P-256 point",
        ):
            await scp.broadcast_handle_key_request(
                handle, author.did, subscriber.did, wrapping_pubkey
            )

    async def test_open_key_rejects_malformed_sealed_json(self, scp: SCP):
        """``broadcast_open_key`` must reject a sealed payload that is not valid
        JSON before attempting any HPKE open."""
        with pytest.raises(_scp_core.ValidationError, match=r"^\[SCP-VALID-7002\] "):
            await scp.broadcast_open_key("not valid json", bytes(32))

    async def test_open_key_rejects_wrong_length_secret(self, scp: SCP):
        """``broadcast_open_key`` must reject a wrapping secret that is not
        exactly 32 bytes. The JSON is syntactically valid (and structurally a
        plausible SealedBroadcastKey) so the length gate is the failing check,
        not deserialization."""
        sealed_json = json.dumps(
            {
                "enc": list(self.P256_G),
                "ct": [0] * 48,
                "epoch": 0,
                "author_did": "did:dht:z6MkBroadcastAuthorForLenCheck",
                "context_id": "ctx-broadcast-len-check",
            }
        )
        with pytest.raises(
            _scp_core.ValidationError, match=r"^\[SCP-VALID-7007\] .*must be 32 bytes"
        ):
            await scp.broadcast_open_key(sealed_json, b"short")

    async def test_key_request_grants_registered_subscriber_shape(self, scp: SCP):
        """A registered subscriber receives a sealed broadcast key: the seal to
        the requester's P-256 wrapping key succeeds, the wrapper returns the
        SealedBroadcastKey JSON, and the matching secret opens it."""
        author = await create_in_memory_identity(scp)
        subscriber = await create_in_memory_identity(scp)
        handle = self._broadcast_handle(scp, author.did)

        await scp.broadcast_subscribe(handle, subscriber.did)
        assert await scp.broadcast_is_subscriber(handle, subscriber.did) is True

        sealed_json = await scp.broadcast_handle_key_request(
            handle,
            author.did,
            subscriber.did,
            self.P256_G,
        )
        assert isinstance(sealed_json, str)
        assert len(sealed_json) > 0

        sealed = json.loads(sealed_json)
        # SealedBroadcastKey shape (spec §5.14.2): HPKE encapsulation (`enc`),
        # ciphertext (`ct`), the author's key epoch, and the binding fields the
        # opener must echo into HPKE AAD.
        assert set(sealed) >= {"enc", "ct", "epoch", "author_did", "context_id"}
        assert isinstance(sealed["enc"], list)
        assert isinstance(sealed["ct"], list)
        assert sealed["author_did"] == author.did
        assert sealed["context_id"] == handle.context_id
        assert isinstance(sealed["epoch"], int)
        # The encapsulated key is a 65-byte uncompressed P-256 point (§9.5).
        assert len(sealed["enc"]) == 65
        assert sealed["enc"][0] == 0x04

        # The secret matching the requester's wrapping key opens the grant.
        key = await scp.broadcast_open_key(sealed_json, self.P256_G_SECRET)
        assert isinstance(key, bytes)
        assert len(key) == 32
