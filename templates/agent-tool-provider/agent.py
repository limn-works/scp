"""SCP agent that registers outlets in a context and serves them via MCP.

Demonstrates the outlet lifecycle:
  1. Create an identity and a context with outlet capabilities.
  2. Register outlet definitions (calculator, search) with JSON schemas through
     ``ctx.outlets.register``. No outlet Commit can be built until SCP-342, so
     each registration refuses with ``SCP-OUTLET-6036`` and the agent logs the
     code.
  3. Attach Python handler functions to each outlet the context holds.
  4. Mint a UCAN token that authorizes invoking those Query outlets.
  5. Invoke the outlets programmatically through ``ctx.outlets.invoke``.
  6. Optionally serve the context's outlets to an MCP client over stdio.

Usage:
    pip install -e ../../bindings/python
    export SCP_KEY_PASSPHRASE=...      # seals $HOME/.scp/keys.bin
    export SCP_STORAGE_PASSPHRASE=...  # encrypts the SQLCipher database
    python agent.py
    python agent.py --mcp              # also start an MCP stdio server
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import os
import sys
from pathlib import Path
from typing import Any

from scp_sdk import (
    SCP,
    Capability,
    Context,
    CustodyType,
    MemoryScope,
    OutletDefinition,
    OutletError,
    OutletKind,
    TestVector,
)
from scp_sdk.outlets import OutletRegistrationPolicy

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("tool-agent")


# ---------------------------------------------------------------------------
# Outlet definitions
# ---------------------------------------------------------------------------


# The SHA-256 of the artifact that implements both outlets: this file.
IMPLEMENTATION_HASH = hashlib.sha256(Path(__file__).read_bytes()).digest()


def calculator_outlet(operator_did: str) -> OutletDefinition:
    """Return the calculator outlet definition operated by ``operator_did``."""
    return OutletDefinition(
        name="calculator",
        description="Evaluate arithmetic expressions with two operands.",
        kind=OutletKind.Query,
        reads_context=frozenset(),
        declared_capabilities=[],
        message_catalog=[],
        implementation_hash=IMPLEMENTATION_HASH,
        input_schema={
            "type": "object",
            "properties": {
                "a": {"type": "number", "description": "First operand"},
                "b": {"type": "number", "description": "Second operand"},
                "op": {
                    "type": "string",
                    "enum": ["add", "sub", "mul", "div", "pow"],
                    "description": "Arithmetic operation",
                },
            },
            "required": ["a", "b", "op"],
        },
        output_schema={
            "type": "object",
            "properties": {
                "result": {"type": "number"},
            },
            "required": ["result"],
        },
        operator=operator_did,
        test_vectors=[
            TestVector(
                input={"a": 3, "b": 4, "op": "add"},
                expected_output={"result": 7},
                description="simple addition",
            ),
            TestVector(
                input={"a": 10, "b": 3, "op": "mul"},
                expected_output={"result": 30},
                description="multiplication",
            ),
        ],
    )


def search_outlet(operator_did: str) -> OutletDefinition:
    """Return the search outlet definition operated by ``operator_did``."""
    return OutletDefinition(
        name="search",
        description="Search a knowledge base by keyword query.",
        kind=OutletKind.Query,
        reads_context=frozenset(),
        declared_capabilities=[],
        message_catalog=[],
        implementation_hash=IMPLEMENTATION_HASH,
        input_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query"},
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum number of results to return",
                },
            },
            "required": ["query"],
        },
        output_schema={
            "type": "object",
            "properties": {
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "snippet": {"type": "string"},
                            "score": {"type": "number"},
                        },
                    },
                },
                "total": {"type": "integer"},
            },
            "required": ["results", "total"],
        },
        operator=operator_did,
        test_vectors=[
            TestVector(
                input={"query": "SCP protocol"},
                expected_output={
                    "results": [
                        {
                            "title": "SCP Overview",
                            "snippet": "Shared Context Protocol...",
                            "score": 0.95,
                        }
                    ],
                    "total": 1,
                },
                description="basic keyword search",
            ),
        ],
    )


# ---------------------------------------------------------------------------
# Tool handler implementations
# ---------------------------------------------------------------------------

# A simple in-memory knowledge base for the search tool demo.
_KNOWLEDGE_BASE: list[dict[str, str]] = [
    {
        "title": "SCP Overview",
        "content": "Shared Context Protocol provides cryptographically verifiable "
        "identity, governed interaction spaces, and trustworthy communication.",
    },
    {
        "title": "DID Identity",
        "content": "SCP uses did:dht as the primary DID method with Ed25519 keys "
        "for signing and verification.",
    },
    {
        "title": "MLS Encryption",
        "content": "Contexts use MLS (Messaging Layer Security) for group encryption "
        "with forward secrecy and post-compromise security.",
    },
    {
        "title": "UCAN Authorization",
        "content": "Capability-based authorization via UCAN tokens. Every action "
        "requires a valid UCAN with the appropriate capability.",
    },
    {
        "title": "Tool System",
        "content": "Tools are registered in contexts with JSON schemas. Invocation "
        "requires UCAN authorization and respects capability ceilings.",
    },
]


def handle_calculator(input_data: dict[str, Any]) -> dict[str, Any]:
    """Execute an arithmetic operation.

    Args:
        input_data: Dict with keys ``a`` (number), ``b`` (number),
            ``op`` (one of add/sub/mul/div/pow).

    Returns:
        Dict with key ``result`` containing the computed value.
    """
    a: float = input_data["a"]
    b: float = input_data["b"]
    op: str = input_data["op"]

    operations: dict[str, Any] = {
        "add": lambda x, y: x + y,
        "sub": lambda x, y: x - y,
        "mul": lambda x, y: x * y,
        "div": lambda x, y: x / y if y != 0 else math.inf,
        "pow": lambda x, y: x**y,
    }

    if op not in operations:
        return {"error": f"unknown operation: {op}"}

    result = operations[op](a, b)
    return {"result": result}


def handle_search(input_data: dict[str, Any]) -> dict[str, Any]:
    """Search the in-memory knowledge base.

    Args:
        input_data: Dict with keys ``query`` (string) and optional
            ``max_results`` (int, default 10).

    Returns:
        Dict with keys ``results`` (list of matches) and ``total`` (count).
    """
    query: str = input_data["query"].lower()
    max_results: int = input_data.get("max_results", 10)

    scored: list[dict[str, Any]] = []
    for entry in _KNOWLEDGE_BASE:
        title_lower = entry["title"].lower()
        content_lower = entry["content"].lower()

        # Simple relevance scoring: count query-term occurrences.
        score = 0.0
        for term in query.split():
            if term in title_lower:
                score += 0.5
            if term in content_lower:
                score += 0.3

        if score > 0:
            scored.append(
                {
                    "title": entry["title"],
                    "snippet": entry["content"][:120] + "...",
                    "score": round(score, 2),
                }
            )

    # Sort by descending score and limit.
    scored.sort(key=lambda x: x["score"], reverse=True)
    results = scored[:max_results]

    return {"results": results, "total": len(results)}


# ---------------------------------------------------------------------------
# Agent lifecycle
# ---------------------------------------------------------------------------


async def run_agent(*, enable_mcp: bool = False) -> None:
    """Run the outlet-provider agent.

    Args:
        enable_mcp: When ``True``, serve the context's outlets to an
            MCP client over stdio until the client disconnects.
    """
    storage_dir = Path.home() / ".scp" / "agent-tool-provider"
    storage_dir.mkdir(parents=True, exist_ok=True)
    async with SCP(
        storage={
            "type": "sqlite",
            "path": str(storage_dir),
            "passphrase": os.environ["SCP_STORAGE_PASSPHRASE"],
        }
    ) as scp:
        # 1. Create an identity whose keys live in the passphrase-sealed key file.
        identity = await scp.identity_create(CustodyType.ENCRYPTED_FILE)
        logger.info("Created identity: %s", identity.did)

        # 2. Create a context with outlet and messaging capabilities.
        ctx = await scp.context_create(
            identity.did,
            {
                "ceiling": [
                    Capability.OUTLET_REGISTER.value,
                    Capability.OUTLET_QUERY_ALL.value,
                    Capability.MESSAGES_READ.value,
                    Capability.MESSAGES_WRITE.value,
                ],
                "memory_scope": MemoryScope.EPHEMERAL.value,
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
            },
        )
        logger.info("Created context: %s (state=%s)", ctx.context_id, ctx.state)

        # 3. Register both outlets. The bridge validates each definition, then
        #    refuses with SCP-OUTLET-6036: no outlet Commit can be built until
        #    SCP-342.
        for definition in (
            calculator_outlet(identity.did),
            search_outlet(identity.did),
        ):
            await register_or_report(ctx, definition)
        outlets = await ctx.outlets.list()
        logger.info("Context holds %d outlet(s)", len(outlets))
        if not outlets:
            logger.info("No outlet to invoke or serve; agent complete.")
            return

        # 4. Attach the handler function that runs when each outlet is invoked.
        for outlet in outlets:
            await scp.mcp_register_outlet_handler(
                ctx.context_id, outlet.name, OUTLET_HANDLERS[outlet.name]
            )
        logger.info("Outlet handlers attached")

        # 5. Mint a UCAN token that authorizes invoking these Query outlets.
        token = await scp.ucan_mint(
            ctx.context_id,
            identity.did,
            [Capability.outlet_query(outlet.outlet_id.raw) for outlet in outlets],
        )
        logger.info("Minted UCAN token: %s", token.token_id)

        # 6. Invoke each outlet with its example inputs. Awaiting the handle
        #    drains the stream to its aggregated result.
        for outlet in outlets:
            logger.info("--- %s invocations ---", outlet.name)
            for example_input in EXAMPLE_INPUTS[outlet.name]:
                handle = ctx.outlets.invoke(
                    outlet.outlet_id,
                    json.dumps(example_input),
                    ucan_token=token.encoded,
                )
                aggregate = await handle
                logger.info("  %r -> %r", example_input, aggregate.value)

        # 7. Optionally serve the context's outlets to an MCP client over stdio.
        if enable_mcp:
            logger.info("--- Starting MCP server (transport=stdio) ---")
            server = await scp.mcp_serve(
                identity.did, [ctx.context_id], "stdio", token.encoded
            )
            try:
                # Returns when the MCP client closes stdin.
                await scp.mcp_server_wait(server)
            finally:
                await scp.mcp_server_stop(server)
        else:
            logger.info(
                "Outlet invocations complete. Pass --mcp to start an MCP server."
            )

    logger.info("Agent complete.")


#: The handler each outlet name runs.
OUTLET_HANDLERS: dict[str, Any] = {
    "calculator": handle_calculator,
    "search": handle_search,
}

#: The inputs the agent invokes each outlet with.
EXAMPLE_INPUTS: dict[str, list[dict[str, Any]]] = {
    "calculator": [
        {"a": 7, "b": 3, "op": "mul"},
        {"a": 100, "b": 37, "op": "sub"},
        {"a": 2, "b": 10, "op": "pow"},
    ],
    "search": [
        {"query": "encryption MLS"},
        {"query": "UCAN capability authorization", "max_results": 3},
    ],
}


async def register_or_report(ctx: Context, definition: OutletDefinition) -> None:
    """Register ``definition`` in ``ctx``, or log the code it was refused with."""
    try:
        outlet_id = await ctx.outlets.register(definition)
        logger.info("Registered outlet %s: %s", definition.name, outlet_id.raw)
    except OutletError as refused:
        logger.info("Registration of %s refused: %s", definition.name, refused.code)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def cli() -> None:
    """Parse arguments and run the agent."""
    asyncio.run(run_agent(enable_mcp="--mcp" in sys.argv))


if __name__ == "__main__":
    cli()
