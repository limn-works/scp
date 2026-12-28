"""MCP (Model Context Protocol) adapter types for SCP.

Phase 4 PR 5 Agent B+C (#1549) collapsed :class:`McpServer` and
:class:`McpClient` into pure handle wrappers. Use
:meth:`scp_sdk.SCP.mcp_serve` to start a server and
:meth:`scp_sdk.SCP.mcp_client_connect_stdio` /
:meth:`scp_sdk.SCP.mcp_client_connect_sse` to connect a client. Every
subsequent operation (``list_tools``, ``invoke``, ``stop``,
``disconnect``, etc.) lives on :class:`scp_sdk.SCP`.

Per-instance migration moved the stdio allowlist onto each :class:`SCP` instance.
Use :meth:`scp_sdk.SCP.mcp_configure_stdio_allowlist`,
:meth:`scp_sdk.SCP.mcp_disable_stdio_allowlist`,
:meth:`scp_sdk.SCP.mcp_reset_stdio_allowlist`, and
:meth:`scp_sdk.SCP.mcp_get_stdio_allowlist` — the previous module-level
free functions were deleted because they implied a process-global state
that no longer exists.

See ``.docs/adrs/phase-3.md`` ADR-015 for the full design, ADR-048 for
the façade consolidation rationale, and ADR-048 §1 for the per-instance
multi-instance neutrality requirement.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from scp_sdk.errors import McpError

if TYPE_CHECKING:
    from scp_sdk.scp import McpAllowlistState

logger = logging.getLogger("scp_sdk")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Supported MCP transport modes.
_VALID_TRANSPORTS: frozenset[str] = frozenset({"stdio", "sse"})

#: Default allowlist of MCP server binaries for stdio transport.
#: Matches the Rust-side ``DEFAULT_ALLOWLIST`` in ``scp-mcp/src/allowlist.rs``.
#: The Rust layer is the single source of truth; use
#: :meth:`scp_sdk.SCP.mcp_get_stdio_allowlist` to query the live state at runtime.
DEFAULT_STDIO_ALLOWLIST: frozenset[str] = frozenset(
    {
        "uvx",
        "npx",
        "bunx",
        "pipx",
        "python",
        "python3",
        "node",
        "bun",
        "deno",
        "docker",
        "podman",
        "scp-mcp",
    }
)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class McpToolDefinition:
    """An MCP tool definition as returned by an external MCP server.

    Represents a tool available for invocation, with its name, description,
    and JSON Schema for input parameters.
    """

    #: The tool name.
    name: str

    #: Human-readable description of the tool.
    description: str | None = None

    #: JSON Schema describing the tool's input parameters.
    input_schema: dict[str, Any] = field(default_factory=dict)


@dataclass
class McpProvenance:
    """SCP provenance metadata for results from external MCP tool calls.

    Records the external tool source, the invoking agent's DID, the SCP
    context in which the invocation was made, and the timestamp.
    """

    #: The source of the tool result, formatted as ``"mcp:{tool_name}"``.
    source: str

    #: The DID of the agent that invoked the tool.
    invoked_by: str

    #: The SCP context ID in which the invocation was made.
    context: str

    #: The timestamp of the invocation (milliseconds since Unix epoch).
    timestamp: int


@dataclass
class McpToolResult:
    """The result of invoking an external MCP tool, wrapped with SCP provenance.

    Contains the tool output content, an error flag, and provenance metadata
    tracing the result to its source.
    """

    #: The tool output content (list of content items).
    content: list[dict[str, Any]]

    #: Whether the tool call resulted in an error.
    is_error: bool

    #: SCP provenance metadata.
    provenance: McpProvenance


# ---------------------------------------------------------------------------
# McpServer / McpClient — pure handle wrappers
# ---------------------------------------------------------------------------


class McpServer:
    """Opaque handle to a running MCP server.

    Construct via :meth:`scp_sdk.SCP.mcp_serve`. All lifecycle operations
    (``stop``, ``wait``, ``info``) live on :class:`scp_sdk.SCP` and take
    the ``McpServer`` object itself.
    """

    __slots__ = ("_raw_handle",)

    def __init__(self, handle: Any) -> None:
        self._raw_handle = handle


class McpClient:
    """Opaque handle to a connected MCP client.

    Construct via :meth:`scp_sdk.SCP.mcp_client_connect_stdio` or
    :meth:`scp_sdk.SCP.mcp_client_connect_sse`. All operations
    (``list_tools``, ``invoke``, ``disconnect``, ``info``) live on
    :class:`scp_sdk.SCP` and take the ``McpClient`` object itself.
    """

    __slots__ = ("_raw_handle",)

    def __init__(self, handle: Any) -> None:
        self._raw_handle = handle


# ---------------------------------------------------------------------------
# Pre-flight client-connect validation
#
# The stdio allowlist itself is per-instance state on the Rust bridge and
# accessed through :class:`scp_sdk.SCP` methods. This pure
# helper validates connect parameters and, when an instance allowlist
# snapshot is provided, performs a defense-in-depth membership check
# before crossing the FFI boundary.
# ---------------------------------------------------------------------------


def validate_client_connect(
    transport: str,
    *,
    command: list[str] | None = None,
    url: str | None = None,
    allowlist_state: McpAllowlistState | None = None,
) -> None:
    """Validate MCP client connect parameters before FFI dispatch.

    Raises :class:`~scp_sdk.errors.McpError` with a canonical
    error code when a parameter is missing or the stdio command shape is
    invalid (path, missing).

    When *allowlist_state* is supplied (typically the dict returned by
    :meth:`scp_sdk.SCP.mcp_get_stdio_allowlist`), the basename is also
    checked against ``allowlist_state["allowed"]`` unless
    ``allowlist_state["unrestricted"]`` is ``True``. Callers without an
    instance can omit *allowlist_state* — the bridge will still reject
    unlisted commands, but only after the FFI round-trip.
    """
    if transport not in _VALID_TRANSPORTS:
        raise McpError(
            f"transport must be 'stdio' or 'sse', got {transport!r}",
            code="SCP-MCP-10002",
        )

    if transport == "stdio" and not command:
        raise McpError(
            "command is required for stdio transport",
            code="SCP-MCP-10004",
        )

    if transport == "sse" and not url:
        raise McpError(
            "url is required for sse transport",
            code="SCP-MCP-10005",
        )

    if transport == "stdio" and command:
        import os

        binary = command[0]
        basename = os.path.basename(binary)

        # Mirror the Rust-side `validate_command` rejection rules so the
        # SDK pre-flight catches the same shapes the bridge would. On Unix,
        # `os.path.basename` does not strip backslashes — explicit check
        # covers ``..\\bin\\sh`` (the same gap `validate_command` documents
        # in `crates/scp-mcp/src/allowlist.rs`).
        if binary != basename or "\\" in binary:
            raise McpError(
                f"command must be a bare binary name, not a path: "
                f"'{binary}'. The OS will resolve it via PATH.",
                code="SCP-MCP-10006",
            )

        if allowlist_state is not None:
            # `McpAllowlistState` is a `TypedDict` with concrete keys —
            # access them directly so type-checkers can verify the
            # contract instead of widening to `Any`.
            unrestricted = allowlist_state["unrestricted"]
            allowed_set = allowlist_state["allowed"]
            if not unrestricted and basename not in allowed_set:
                allowed = sorted(allowed_set)
                raise McpError(
                    f"command '{basename}' is not in the MCP stdio allowlist. "
                    f"Allowed: {allowed}. "
                    f"Call scp.mcp_configure_stdio_allowlist("
                    f"['{basename}']) first.",
                    code="SCP-MCP-10006",
                )


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


#: Environment variable the ``scp-mcp serve`` command reads the storage
#: passphrase from. The command takes no passphrase argument, because a
#: command line is readable by every process on the host.
STORAGE_PASSPHRASE_ENV = "SCP_STORAGE_PASSPHRASE"


def _serve_parser() -> Any:
    """Build the ``scp-mcp`` argument parser."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="scp-mcp",
        description="SCP MCP adapter -- expose SCP contexts as MCP tools",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve_parser = subparsers.add_parser(
        "serve",
        help="Start an MCP server for a given SCP identity",
    )
    serve_parser.add_argument(
        "--identity",
        required=True,
        help="DID of the SCP identity to serve; the identity must be in --storage",
    )
    serve_parser.add_argument(
        "--storage",
        required=True,
        help=(
            "Directory of the SQLCipher store that holds the identity and its "
            f"contexts; the passphrase comes from ${STORAGE_PASSPHRASE_ENV}"
        ),
    )
    serve_parser.add_argument(
        "--node",
        required=True,
        help="URL of the SCP node to connect to",
    )
    # The context boundary is the security boundary, and a required choice is
    # a required field: the operator names every context the model may act
    # in, and the server reaches no other (ADR-015 criterion 8).
    serve_parser.add_argument(
        "--context",
        dest="contexts",
        action="append",
        required=True,
        help="ID of a context to serve; repeat for each context",
    )
    # An SSE server a bridge starts returns neither its port nor its bearer
    # token, so no client could reach one this command started (SCP-049).
    serve_parser.add_argument(
        "--transport",
        choices=["stdio"],
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    return parser


def cli_main() -> None:
    """CLI entry point for ``scp-mcp serve``.

    Parses command-line arguments and starts an MCP server for a given
    SCP identity. Suitable for integration with MCP hosts that launch
    servers as subprocesses.

    Usage::

        SCP_STORAGE_PASSPHRASE=... scp-mcp serve --identity <did> \\
            --storage <directory> --node <node_url> \\
            --context <context_id> [--context <context_id> ...] --transport stdio
    """
    import asyncio
    import os

    parser = _serve_parser()
    args = parser.parse_args()

    if args.command == "serve":
        # The variable leaves the environment before the store opens, so no
        # process this one starts inherits the passphrase.
        passphrase = os.environ.pop(STORAGE_PASSPHRASE_ENV, None)
        if not passphrase:
            parser.error(f"{STORAGE_PASSPHRASE_ENV} must hold the passphrase of --storage")
        asyncio.run(
            _cli_serve(
                args.identity,
                args.storage,
                passphrase,
                args.node,
                args.contexts,
                args.transport,
            )
        )


async def _cli_serve(
    did: str,
    storage_path: str,
    passphrase: str,
    node_url: str,
    context_ids: list[str],
    transport: str,
) -> None:
    """Internal async implementation of the ``scp-mcp serve`` command.

    Opens the SQLCipher store at *storage_path*, loads the identity from
    it, restores the contexts it holds, connects to the node, and serves
    exactly *context_ids*. Owns its own :class:`SCP` instance — CLI entry
    points always construct a fresh instance (ADR-048).

    Raises:
        SystemExit: when *context_ids* is empty, or names a context in which
            the identity is not a member.
    """
    from scp_sdk.scp import SCP

    if not context_ids:
        raise SystemExit("scp-mcp serve: name at least one --context")

    logger.info(
        "scp-mcp serve: identity=%s, node=%s, transport=%s",
        did,
        node_url,
        transport,
    )

    with SCP(storage={"type": "sqlite", "path": storage_path, "passphrase": passphrase}) as scp:
        # Step 1: Load the identity from the durable store.
        await scp.identity_load(did)

        # Step 2: Restore the contexts the store holds into the runtime.
        await scp.restore_all_contexts()

        # Step 3: Connect to the node.
        await scp.transport_connect(node_url)

        # Step 4: Every named context must be one the identity is a member of.
        context_handles = await scp.mcp_load_contexts(did, node_url)
        member_of = {h["context_id"] for h in context_handles}
        for context_id in context_ids:
            if context_id not in member_of:
                raise SystemExit(
                    f"scp-mcp serve: identity {did} is not a member of context {context_id}"
                )

        # Step 5: Start the MCP server.
        handle = await scp.mcp_serve(did, context_ids, transport)

        logger.info(
            "MCP server running: %d contexts, transport=%s",
            len(context_ids),
            transport,
        )

        # Block until the server exits (stdin EOF for stdio).
        try:
            await scp.mcp_server_wait(handle)
        except KeyboardInterrupt:
            logger.info("Received interrupt, shutting down MCP server")
            await scp.mcp_server_stop(handle)


__all__ = [
    "DEFAULT_STDIO_ALLOWLIST",
    "STORAGE_PASSPHRASE_ENV",
    "McpClient",
    "McpProvenance",
    "McpServer",
    "McpToolDefinition",
    "McpToolResult",
    "cli_main",
    "validate_client_connect",
]
