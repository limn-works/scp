"""Tests for the SCP MCP adapter Python wrapper.

Covers:
- McpToolDefinition / McpProvenance / McpToolResult dataclass construction
- :meth:`SCP.mcp_client_connect_sse` / ``mcp_client_connect_stdio`` input
  validation (transport/command/url/allowlist)
- :func:`validate_client_connect` pure-Python pre-flight validation
- CLI entry point argument parsing
- Module-level ``__all__`` and package re-exports
- ``DEFAULT_STDIO_ALLOWLIST`` invariants
- Per-instance allowlist API on :class:`SCP`:
  ``mcp_configure_stdio_allowlist``, ``mcp_disable_stdio_allowlist``,
  ``mcp_reset_stdio_allowlist``, ``mcp_get_stdio_allowlist``
- ``examples/mcp_integration.py`` dials the ``GET`` route the SCP SSE server's
  router in ``crates/scp-mcp/src/sse.rs`` declares

Phase 4 PR 5 Agent B+C (#1549) collapsed :class:`McpServer` and
:class:`McpClient` into pure handle wrappers. :func:`serve_mcp` /
:meth:`McpClient.connect` / :meth:`McpServer.stop` etc. are now methods
on :class:`scp_sdk.SCP` — see :meth:`SCP.mcp_serve`,
:meth:`SCP.mcp_client_connect_stdio`, :meth:`SCP.mcp_client_connect_sse`,
and :meth:`SCP.mcp_server_stop`.

Per-instance migration moved the stdio allowlist onto each :class:`SCP` instance —
the previous module-level free functions were deleted; tests drive the
per-instance methods on :class:`SCP` instead.

Tests mock the ``_native`` bridge where needed; no Rust extension required.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scp_sdk.errors import McpError
from scp_sdk.mcp import (
    DEFAULT_STDIO_ALLOWLIST,
    STORAGE_PASSPHRASE_ENV,
    McpClient,
    McpProvenance,
    McpServer,
    McpToolDefinition,
    McpToolResult,
    cli_main,
    validate_client_connect,
)

#: The repository root, three levels above this file.
_REPO_ROOT = Path(__file__).resolve().parents[3]
#: ``bindings/python``, which holds ``examples/`` and this ``tests/`` directory.
_PYTHON_ROOT = Path(__file__).resolve().parents[1]

# -----------------------------------------------------------------------
# McpToolDefinition tests
# -----------------------------------------------------------------------


class TestMcpToolDefinition:
    """Tests for the McpToolDefinition dataclass."""

    def test_construction_with_all_fields(self) -> None:
        tool = McpToolDefinition(
            name="weather_lookup",
            description="Look up weather for a city",
            input_schema={"type": "object", "properties": {"city": {"type": "string"}}},
        )
        assert tool.name == "weather_lookup"
        assert tool.description == "Look up weather for a city"
        assert tool.input_schema["type"] == "object"

    def test_construction_with_defaults(self) -> None:
        tool = McpToolDefinition(name="simple_tool")
        assert tool.name == "simple_tool"
        assert tool.description is None
        assert tool.input_schema == {}

    def test_equality(self) -> None:
        a = McpToolDefinition(name="tool_a", description="desc")
        b = McpToolDefinition(name="tool_a", description="desc")
        assert a == b

    def test_inequality_on_name(self) -> None:
        a = McpToolDefinition(name="tool_a")
        b = McpToolDefinition(name="tool_b")
        assert a != b


# -----------------------------------------------------------------------
# McpProvenance tests
# -----------------------------------------------------------------------


class TestMcpProvenance:
    """Tests for the McpProvenance dataclass."""

    def test_construction(self) -> None:
        prov = McpProvenance(
            source="mcp:weather_lookup",
            invoked_by="did:dht:z6MkAlice",
            context="ctx-cooking",
            timestamp=1_700_000_000_000,
        )
        assert prov.source == "mcp:weather_lookup"
        assert prov.invoked_by == "did:dht:z6MkAlice"
        assert prov.context == "ctx-cooking"
        assert prov.timestamp == 1_700_000_000_000

    def test_source_format_convention(self) -> None:
        prov = McpProvenance(
            source="mcp:some_tool",
            invoked_by="did:dht:z6MkAlice",
            context="ctx-1",
            timestamp=0,
        )
        assert prov.source.startswith("mcp:")


# -----------------------------------------------------------------------
# McpToolResult tests
# -----------------------------------------------------------------------


class TestMcpToolResult:
    """Tests for the McpToolResult dataclass."""

    def test_construction_success(self) -> None:
        prov = McpProvenance(
            source="mcp:search",
            invoked_by="did:dht:z6MkAlice",
            context="ctx-abc",
            timestamp=1_700_000_000_000,
        )
        result = McpToolResult(
            content=[{"type": "text", "text": "result"}],
            is_error=False,
            provenance=prov,
        )
        assert result.content[0]["text"] == "result"
        assert result.is_error is False
        assert result.provenance is prov

    def test_construction_error(self) -> None:
        prov = McpProvenance(
            source="mcp:failing_tool",
            invoked_by="did:dht:z6MkAlice",
            context="ctx-abc",
            timestamp=1_700_000_000_000,
        )
        result = McpToolResult(
            content=[{"type": "text", "text": "error message"}],
            is_error=True,
            provenance=prov,
        )
        assert result.is_error is True

    def test_empty_content(self) -> None:
        prov = McpProvenance(
            source="mcp:noop",
            invoked_by="did:dht:z6MkAlice",
            context="ctx-1",
            timestamp=0,
        )
        result = McpToolResult(content=[], is_error=False, provenance=prov)
        assert result.content == []

    def test_provenance_equality(self) -> None:
        a = McpProvenance(source="mcp:x", invoked_by="did:dht:zA", context="ctx-1", timestamp=1)
        b = McpProvenance(source="mcp:x", invoked_by="did:dht:zA", context="ctx-1", timestamp=1)
        assert a == b


# -----------------------------------------------------------------------
# _VALID_TRANSPORTS tests
# -----------------------------------------------------------------------


class TestValidTransports:
    """Tests for the private ``_VALID_TRANSPORTS`` constant."""

    def test_contains_stdio(self) -> None:
        from scp_sdk.mcp import _VALID_TRANSPORTS

        assert "stdio" in _VALID_TRANSPORTS

    def test_contains_sse(self) -> None:
        from scp_sdk.mcp import _VALID_TRANSPORTS

        assert "sse" in _VALID_TRANSPORTS

    def test_is_frozen(self) -> None:
        from scp_sdk.mcp import _VALID_TRANSPORTS

        assert isinstance(_VALID_TRANSPORTS, frozenset)

    def test_only_two_transports(self) -> None:
        from scp_sdk.mcp import _VALID_TRANSPORTS

        assert len(_VALID_TRANSPORTS) == 2


# -----------------------------------------------------------------------
# validate_client_connect (pure-Python pre-flight) tests
# -----------------------------------------------------------------------


class TestValidateClientConnect:
    """Tests for :func:`validate_client_connect` — the pure-Python guard."""

    def test_rejects_invalid_transport(self) -> None:
        with pytest.raises(McpError, match="transport must be"):
            validate_client_connect("http", command=["echo"])

    def test_stdio_requires_command(self) -> None:
        with pytest.raises(McpError, match="command is required"):
            validate_client_connect("stdio")

    def test_sse_requires_url(self) -> None:
        with pytest.raises(McpError, match="url is required"):
            validate_client_connect("sse")

    def test_validation_error_codes(self) -> None:
        with pytest.raises(McpError) as exc_info:
            validate_client_connect("invalid")
        assert exc_info.value.code == "SCP-MCP-10002"

        with pytest.raises(McpError) as exc_info:
            validate_client_connect("stdio")
        assert exc_info.value.code == "SCP-MCP-10004"

        with pytest.raises(McpError) as exc_info:
            validate_client_connect("sse")
        assert exc_info.value.code == "SCP-MCP-10005"

    def test_rejects_absolute_path(self) -> None:
        with pytest.raises(McpError, match="bare binary name"):
            validate_client_connect("stdio", command=["/usr/bin/node"])

    def test_rejects_relative_path(self) -> None:
        with pytest.raises(McpError, match="bare binary name"):
            validate_client_connect("stdio", command=["./node"])

    def test_rejects_path_traversal(self) -> None:
        with pytest.raises(McpError, match="bare binary name"):
            validate_client_connect("stdio", command=["../../bin/node"])

    def test_path_rejection_error_code(self) -> None:
        with pytest.raises(McpError) as exc_info:
            validate_client_connect("stdio", command=["/tmp/evil/node"])
        assert exc_info.value.code == "SCP-MCP-10006"

    def test_rejects_non_allowlist_binary(self) -> None:
        # Caller supplies a snapshot of an instance's allowlist.
        default_state = {
            "allowed": sorted(DEFAULT_STDIO_ALLOWLIST),
            "unrestricted": False,
        }
        with pytest.raises(McpError, match="allowlist"):
            validate_client_connect(
                "stdio",
                command=["my-custom-server"],
                allowlist_state=default_state,
            )

    def test_allows_configured_binary(self) -> None:
        # Simulate an instance-allowlist snapshot that includes the binary.
        custom_state = {
            "allowed": [*sorted(DEFAULT_STDIO_ALLOWLIST), "any-binary"],
            "unrestricted": False,
        }
        # Does not raise.
        validate_client_connect(
            "stdio",
            command=["any-binary"],
            allowlist_state=custom_state,
        )

    def test_allowlist_check_skipped_when_state_omitted(self) -> None:
        # Without a state snapshot, the pre-flight only checks shape;
        # bridge-level enforcement still applies on the FFI round-trip.
        validate_client_connect("stdio", command=["my-custom-server"])

    def test_unrestricted_state_allows_any_binary(self) -> None:
        unrestricted_state = {"allowed": [], "unrestricted": True}
        validate_client_connect(
            "stdio",
            command=["totally-unknown"],
            allowlist_state=unrestricted_state,
        )


# -----------------------------------------------------------------------
# SCP.mcp_client_connect_* validation tests via mocked _native
# -----------------------------------------------------------------------


class TestScpMcpClientConnectValidation:
    """Tests for :meth:`SCP.mcp_client_connect_stdio` /
    :meth:`SCP.mcp_client_connect_sse` pre-flight validation.
    """

    @pytest.mark.asyncio
    async def test_stdio_rejects_empty_command(self) -> None:
        from scp_sdk.scp import SCP

        scp = MagicMock()
        scp._native = MagicMock()
        with pytest.raises(McpError):
            await SCP.mcp_client_connect_stdio(scp, [])

    @pytest.mark.asyncio
    async def test_sse_rejects_missing_url(self) -> None:
        from scp_sdk.scp import SCP

        scp = MagicMock()
        scp._native = MagicMock()
        with pytest.raises(McpError):
            await SCP.mcp_client_connect_sse(scp, "", None)

    @pytest.mark.asyncio
    async def test_sse_forwards_the_auth_token_to_the_native_bridge(self) -> None:
        from scp_sdk.scp import SCP

        scp = MagicMock()
        scp._native = MagicMock()
        scp._native.py_mcp_client_connect_sse.return_value = "mcp-client-1"
        await SCP.mcp_client_connect_sse(scp, "http://127.0.0.1:9/sse", "tok-1")
        scp._native.py_mcp_client_connect_sse.assert_called_once_with(
            "http://127.0.0.1:9/sse", "tok-1"
        )


# -----------------------------------------------------------------------
# Handle wrapper tests
# -----------------------------------------------------------------------


class TestMcpClientWrapper:
    """Tests for the :class:`McpClient` pure-handle wrapper."""

    def test_construction_stores_handle(self) -> None:
        raw = MagicMock()
        client = McpClient(raw)
        assert client._raw_handle is raw


class TestMcpServerWrapper:
    """Tests for the :class:`McpServer` pure-handle wrapper."""

    def test_construction_stores_handle(self) -> None:
        raw = MagicMock()
        server = McpServer(raw)
        assert server._raw_handle is raw


# -----------------------------------------------------------------------
# CLI argument parsing tests
# -----------------------------------------------------------------------


_SERVE_ARGS = [
    "scp-mcp",
    "serve",
    "--identity",
    "did:dht:z6MkTest",
    "--storage",
    "/var/lib/scp-agent",
    "--node",
    "wss://node.test",
    "--context",
    "ctx-1",
]


class TestCliMain:
    """Tests for the :func:`cli_main` entry point."""

    @pytest.mark.parametrize("flag", ["--identity", "--storage", "--node", "--context"])
    def test_serve_command_requires_each_flag(self, flag: str) -> None:
        position = _SERVE_ARGS.index(flag)
        argv = _SERVE_ARGS[:position] + _SERVE_ARGS[position + 2 :]
        with patch.dict("os.environ", {STORAGE_PASSPHRASE_ENV: "pw"}):
            with patch("scp_sdk.mcp._cli_serve") as serve:
                with pytest.raises(SystemExit):
                    with patch("sys.argv", argv):
                        cli_main()
        serve.assert_not_called()

    def test_missing_subcommand_exits(self) -> None:
        with pytest.raises(SystemExit):
            with patch("sys.argv", ["scp-mcp"]):
                cli_main()

    @pytest.mark.parametrize("transport", ["websocket", "sse"])
    def test_a_transport_other_than_stdio_exits(self, transport: str) -> None:
        with patch.dict("os.environ", {STORAGE_PASSPHRASE_ENV: "pw"}):
            with patch("scp_sdk.mcp._cli_serve") as serve:
                with pytest.raises(SystemExit):
                    with patch("sys.argv", [*_SERVE_ARGS, "--transport", transport]):
                        cli_main()
        serve.assert_not_called()

    def test_serve_without_a_passphrase_exits_before_opening_storage(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            with patch("scp_sdk.mcp._cli_serve") as serve:
                with pytest.raises(SystemExit):
                    with patch("sys.argv", _SERVE_ARGS):
                        cli_main()
        serve.assert_not_called()

    def test_serve_passes_the_environment_passphrase_and_the_node(self) -> None:
        with patch.dict("os.environ", {STORAGE_PASSPHRASE_ENV: "pw"}):
            with patch("scp_sdk.mcp._cli_serve", new=MagicMock()) as serve:
                with patch("asyncio.run") as run:
                    with patch("sys.argv", _SERVE_ARGS):
                        cli_main()
        serve.assert_called_once_with(
            "did:dht:z6MkTest",
            "/var/lib/scp-agent",
            "pw",
            "wss://node.test",
            ["ctx-1"],
            "stdio",
        )
        run.assert_called_once_with(serve.return_value)

    def test_serve_takes_every_named_context(self) -> None:
        with patch.dict("os.environ", {STORAGE_PASSPHRASE_ENV: "pw"}):
            with patch("scp_sdk.mcp._cli_serve", new=MagicMock()) as serve:
                with patch("asyncio.run"):
                    with patch("sys.argv", [*_SERVE_ARGS, "--context", "ctx-2"]):
                        cli_main()
        assert serve.call_args.args[4] == ["ctx-1", "ctx-2"]

    def test_serve_removes_the_passphrase_from_the_environment_before_serving(
        self,
    ) -> None:
        import os

        seen: dict[str, bool] = {}

        def serve(*_args: object) -> None:
            seen["inherited"] = STORAGE_PASSPHRASE_ENV in os.environ

        with patch.dict("os.environ", {STORAGE_PASSPHRASE_ENV: "pw"}):
            with patch("scp_sdk.mcp._cli_serve", new=MagicMock(side_effect=serve)) as cli:
                with patch("asyncio.run"):
                    with patch("sys.argv", _SERVE_ARGS):
                        cli_main()
            assert STORAGE_PASSPHRASE_ENV not in os.environ
        assert seen == {"inherited": False}
        assert cli.call_args.args[2] == "pw"


def _cli_scp(context_handles: list[dict[str, str]]) -> MagicMock:
    """A stand-in :class:`SCP` whose async methods record their calls."""
    from unittest.mock import AsyncMock

    scp = MagicMock()
    scp.__enter__.return_value = scp
    # A truthy `__exit__` would swallow the exception under test.
    scp.__exit__.return_value = False
    for name in (
        "identity_load",
        "restore_all_contexts",
        "transport_connect",
        "mcp_serve",
        "mcp_server_wait",
        "mcp_server_stop",
    ):
        setattr(scp, name, AsyncMock())
    scp.mcp_load_contexts = AsyncMock(return_value=context_handles)
    return scp


class TestCliServe:
    """Tests for ``_cli_serve``, the command's body."""

    async def test_serve_opens_the_durable_store_and_serves_its_contexts(self) -> None:
        from scp_sdk.mcp import _cli_serve

        scp = _cli_scp([{"context_id": "ctx-1"}, {"context_id": "ctx-2"}, {"context_id": "ctx-3"}])
        with patch("scp_sdk.scp.SCP", return_value=scp) as constructor:
            await _cli_serve(
                "did:dht:z6MkTest",
                "/var/lib/scp",
                "pw",
                "wss://node.test",
                ["ctx-1", "ctx-2"],
                "stdio",
            )

        constructor.assert_called_once_with(
            storage={"type": "sqlite", "path": "/var/lib/scp", "passphrase": "pw"}
        )
        scp.identity_load.assert_awaited_once_with("did:dht:z6MkTest")
        scp.restore_all_contexts.assert_awaited_once_with()
        scp.transport_connect.assert_awaited_once_with("wss://node.test")
        scp.mcp_load_contexts.assert_awaited_once_with("did:dht:z6MkTest", "wss://node.test")
        scp.mcp_serve.assert_awaited_once_with("did:dht:z6MkTest", ["ctx-1", "ctx-2"], "stdio")
        scp.mcp_server_wait.assert_awaited_once_with(scp.mcp_serve.return_value)

    async def test_serve_exits_when_a_named_context_is_not_a_member_context(self) -> None:
        from scp_sdk.mcp import _cli_serve

        scp = _cli_scp([{"context_id": "ctx-1"}])
        with patch("scp_sdk.scp.SCP", return_value=scp):
            with pytest.raises(SystemExit, match="not a member of context ctx-9"):
                await _cli_serve(
                    "did:dht:z6MkTest",
                    "/var/lib/scp",
                    "pw",
                    "wss://node.test",
                    ["ctx-1", "ctx-9"],
                    "stdio",
                )
        scp.mcp_serve.assert_not_called()

    async def test_serve_refuses_to_start_with_no_context(self) -> None:
        from scp_sdk.mcp import _cli_serve

        scp = _cli_scp([{"context_id": "ctx-1"}])
        with patch("scp_sdk.scp.SCP", return_value=scp) as constructor:
            with pytest.raises(SystemExit, match="at least one --context"):
                await _cli_serve(
                    "did:dht:z6MkTest", "/var/lib/scp", "pw", "wss://node.test", [], "stdio"
                )
        constructor.assert_not_called()


# -----------------------------------------------------------------------
# Package-level re-export tests
# -----------------------------------------------------------------------


class TestPackageReExports:
    """Tests that the top-level package re-exports MCP types."""

    def test_mcp_types_accessible_from_top_level(self) -> None:
        import scp_sdk
        from scp_sdk.scp import McpAllowlistState

        assert scp_sdk.McpClient is McpClient
        assert scp_sdk.McpServer is McpServer
        assert scp_sdk.McpToolDefinition is McpToolDefinition
        assert scp_sdk.McpToolResult is McpToolResult
        assert scp_sdk.McpProvenance is McpProvenance
        assert scp_sdk.McpAllowlistState is McpAllowlistState


# -----------------------------------------------------------------------
# Module __all__ tests
# -----------------------------------------------------------------------


class TestModuleAll:
    """Tests for the module's ``__all__`` export list."""

    def test_all_contains_core_exports(self) -> None:
        from scp_sdk import mcp

        # The four `*_stdio_allowlist` module-level helpers
        # are gone; their per-instance equivalents live on `SCP`.
        required = {
            "DEFAULT_STDIO_ALLOWLIST",
            "McpClient",
            "McpProvenance",
            "McpServer",
            "McpToolDefinition",
            "McpToolResult",
            "cli_main",
            "validate_client_connect",
        }
        assert required.issubset(set(mcp.__all__))

    def test_legacy_module_level_allowlist_helpers_are_gone(self) -> None:
        # Regression guard: ensure the old module-level free-functions
        # are not re-introduced.
        from scp_sdk import mcp

        for legacy_name in (
            "configure_stdio_allowlist",
            "disable_stdio_allowlist",
            "reset_stdio_allowlist",
            "get_stdio_allowlist",
        ):
            assert not hasattr(mcp, legacy_name), (
                f"{legacy_name} must not exist as a module-level helper "
                "— use SCP.mcp_*_stdio_allowlist methods instead."
            )
            assert legacy_name not in mcp.__all__

    def test_all_names_are_importable(self) -> None:
        from scp_sdk import mcp

        for name in mcp.__all__:
            assert hasattr(mcp, name), f"{name} in __all__ but not importable"


# -----------------------------------------------------------------------
# DEFAULT_STDIO_ALLOWLIST tests
# -----------------------------------------------------------------------


class TestDefaultStdioAllowlist:
    """Tests for the :data:`DEFAULT_STDIO_ALLOWLIST` constant."""

    def test_is_frozenset(self) -> None:
        assert isinstance(DEFAULT_STDIO_ALLOWLIST, frozenset)

    def test_contains_known_binaries(self) -> None:
        for name in ("uvx", "npx", "node", "python3", "docker", "scp-mcp"):
            assert name in DEFAULT_STDIO_ALLOWLIST

    def test_does_not_contain_shells(self) -> None:
        for name in ("sh", "bash", "zsh", "fish", "cmd", "powershell"):
            assert name not in DEFAULT_STDIO_ALLOWLIST

    def test_no_paths_in_entries(self) -> None:
        for name in DEFAULT_STDIO_ALLOWLIST:
            assert "/" not in name, f"path separator in allowlist entry: {name}"
            assert "\\" not in name, f"backslash in allowlist entry: {name}"


# -----------------------------------------------------------------------
# Stdio allowlist API tests (pure Python validation, no bridge required)
# -----------------------------------------------------------------------


class TestStdioAllowlistApi:
    """Tests for the per-instance allowlist methods on :class:`SCP`.

    These tests use a real ``SCP(storage={"type": "in_memory"})`` instance — each test
    constructs its own and so runs in parallel safely. Cross-instance
    isolation is exercised by
    :class:`TestStdioAllowlistInstanceIsolation` below.
    """

    def test_configure_with_no_binaries_is_noop(self) -> None:
        """Calling with no binaries should not raise (early return)."""
        from scp_sdk.scp import SCP

        scp = SCP(storage={"type": "in_memory"})
        # Should not raise.
        scp.mcp_configure_stdio_allowlist()
        scp.mcp_configure_stdio_allowlist(additional_binaries=[])

    def test_disable_requires_confirmation(self) -> None:
        from scp_sdk.scp import SCP

        scp = SCP(storage={"type": "in_memory"})
        with pytest.raises(McpError, match="i_trust_all_commands"):
            scp.mcp_disable_stdio_allowlist()

    def test_disable_rejects_false_confirmation(self) -> None:
        from scp_sdk.scp import SCP

        scp = SCP(storage={"type": "in_memory"})
        with pytest.raises(McpError, match="i_trust_all_commands"):
            scp.mcp_disable_stdio_allowlist(i_trust_all_commands=False)

    def test_reset_round_trips(self) -> None:
        """A fresh SCP instance has the default allowlist active."""
        from scp_sdk.scp import SCP

        scp = SCP(storage={"type": "in_memory"})
        scp.mcp_reset_stdio_allowlist()
        state = scp.mcp_get_stdio_allowlist()
        assert "unrestricted" in state
        assert state["unrestricted"] is False
        for name in ("uvx", "npx", "node", "python3"):
            assert name in state["allowed"]

    def test_configure_adds_binaries(self) -> None:
        from scp_sdk.scp import SCP

        scp = SCP(storage={"type": "in_memory"})
        scp.mcp_configure_stdio_allowlist(additional_binaries=["my-mcp-server"])
        state = scp.mcp_get_stdio_allowlist()
        assert "my-mcp-server" in state["allowed"]

    def test_disable_enters_unrestricted(self) -> None:
        from scp_sdk.scp import SCP

        scp = SCP(storage={"type": "in_memory"})
        scp.mcp_disable_stdio_allowlist(i_trust_all_commands=True)
        state = scp.mcp_get_stdio_allowlist()
        assert state["unrestricted"] is True


class TestStdioAllowlistInstanceIsolation:
    """Regression guard: the allowlist is per-instance.

    Disabling enforcement (or extending the allow set) on one
    :class:`SCP` MUST NOT leak into another instance.
    """

    def test_disable_does_not_leak_across_instances(self) -> None:
        from scp_sdk.scp import SCP

        a = SCP(storage={"type": "in_memory"})
        b = SCP(storage={"type": "in_memory"})

        a.mcp_disable_stdio_allowlist(i_trust_all_commands=True)

        # `b` is unaffected.
        b_state = b.mcp_get_stdio_allowlist()
        assert b_state["unrestricted"] is False

        # And `a` reports unrestricted.
        a_state = a.mcp_get_stdio_allowlist()
        assert a_state["unrestricted"] is True

    def test_configure_does_not_leak_across_instances(self) -> None:
        from scp_sdk.scp import SCP

        a = SCP(storage={"type": "in_memory"})
        b = SCP(storage={"type": "in_memory"})

        a.mcp_configure_stdio_allowlist(additional_binaries=["custom-a"])

        a_state = a.mcp_get_stdio_allowlist()
        assert "custom-a" in a_state["allowed"]

        b_state = b.mcp_get_stdio_allowlist()
        assert "custom-a" not in b_state["allowed"]


# ---------------------------------------------------------------------------
# The MCP example dials the path an SCP SSE server serves
# ---------------------------------------------------------------------------


def _sse_get_routes() -> set[str]:
    """Return the GET routes the SCP SSE server's router declares."""
    import re

    source = (_REPO_ROOT / "crates/scp-mcp/src/sse.rs").read_text()
    return set(re.findall(r'\.route\("([^"]+)",\s*get\(', source))


def _connect_sse_url_paths(source: str) -> list[str]:
    """Return the URL path of every string-literal ``mcp_client_connect_sse`` URL."""
    import ast
    from urllib.parse import urlsplit

    paths = []
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "mcp_client_connect_sse"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            paths.append(urlsplit(node.args[0].value).path)
    return paths


class TestMcpExampleSsePath:
    def test_example_dials_a_get_route_the_sse_server_serves(self) -> None:
        routes = _sse_get_routes()
        assert routes == {"/sse"}
        example = _PYTHON_ROOT / "examples/mcp_integration.py"
        paths = _connect_sse_url_paths(example.read_text())
        assert paths, "the example makes no mcp_client_connect_sse call with a literal URL"
        assert all(path in routes for path in paths), paths

    def test_a_path_the_sse_server_does_not_serve_is_detected(self) -> None:
        source = 'client = await scp.mcp_client_connect_sse("http://localhost:8080/mcp", t)'
        paths = _connect_sse_url_paths(source)
        assert paths == ["/mcp"]
        assert not all(path in _sse_get_routes() for path in paths)
