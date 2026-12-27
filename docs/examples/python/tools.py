"""Outlet registration, listing, and invocation within a context.

Demonstrates defining an outlet with JSON schemas and test vectors, the
``ctx.outlets.register`` call, and invoking each outlet the context holds
under a UCAN token scoped to it. No outlet Commit can be built until SCP-342,
so ``register`` refuses with ``SCP-OUTLET-6036`` and the example prints that
code; ``ctx.outlets.list()`` then lists the outlets the context does hold.

Prerequisites:
    pip install scp-sdk
    # or: maturin develop --release (from bindings/python/)
    export SCP_KEY_PASSPHRASE=...      # seals $HOME/.scp/keys.bin
    export SCP_STORAGE_PASSPHRASE=...  # encrypts the SQLCipher database

Usage:
    python tools.py
"""

import asyncio
import hashlib
import os
from pathlib import Path

from scp_sdk import (
    SCP,
    Capability,
    CustodyType,
    MemoryScope,
    OutletDefinition,
    OutletError,
    OutletKind,
    StorageConfig,
    TestVector,
)
from scp_sdk.outlets import OutletRegistrationPolicy


def node_storage(name: str) -> StorageConfig:
    """Return SQLCipher storage at ``$HOME/.scp/<name>``.

    ``SCP_STORAGE_PASSPHRASE`` derives the database key. An unset variable
    raises ``KeyError`` here, before any database opens.
    """
    path = Path.home() / ".scp" / name
    path.mkdir(parents=True, exist_ok=True)
    return {
        "type": "sqlite",
        "path": str(path),
        "passphrase": os.environ["SCP_STORAGE_PASSPHRASE"],
    }


async def main() -> None:
    async with SCP(storage=node_storage("tools-example")) as scp:
        # 1. Create an identity for the outlet operator.
        operator = await scp.identity_create(CustodyType.ENCRYPTED_FILE)
        print(f"Operator DID: {operator.did}")

        # 2. Create a context whose ceiling allows registering and invoking Query outlets.
        ctx = await scp.context_create(
            operator.did,
            {
                "ceiling": [
                    Capability.MESSAGES_READ.value,
                    Capability.OUTLET_REGISTER.value,
                    Capability.OUTLET_QUERY_ALL.value,
                ],
                "memory_scope": MemoryScope.EPHEMERAL.value,
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
            },
        )
        print(f"Context: {ctx.context_id}")

        # 3. Define a calculator outlet with JSON schemas and test vectors.
        calculator = OutletDefinition(
            name="calculator",
            description="A simple arithmetic calculator",
            kind=OutletKind.Query,
            # The calculator reads no context content, exercises no capability
            # through the invoker's handle, and has no message catalog.
            reads_context=frozenset(),
            declared_capabilities=[],
            message_catalog=[],
            # The SHA-256 of the artifact that implements the outlet; this
            # example is its own implementation.
            implementation_hash=hashlib.sha256(Path(__file__).read_bytes()).digest(),
            input_schema={
                "type": "object",
                "properties": {
                    "a": {"type": "number"},
                    "b": {"type": "number"},
                    "op": {"type": "string", "enum": ["add", "sub", "mul"]},
                },
                "required": ["a", "b", "op"],
            },
            output_schema={
                "type": "object",
                "properties": {"result": {"type": "number"}},
                "required": ["result"],
            },
            operator=operator.did,
            test_vectors=[
                TestVector(
                    input={"a": 2, "b": 3, "op": "add"},
                    expected_output={"result": 5},
                    description="2 + 3 = 5",
                ),
                TestVector(
                    input={"a": 7, "b": 3, "op": "mul"},
                    expected_output={"result": 21},
                    description="7 * 3 = 21",
                ),
            ],
        )

        # 4. Register the outlet. The bridge validates the definition, then
        #    refuses with SCP-OUTLET-6036: no outlet Commit can be built until
        #    SCP-342.
        try:
            outlet_id = await ctx.outlets.register(calculator)
            print(f"\nOutlet registered: {outlet_id.raw}")
        except OutletError as refused:
            print(f"\nRegistration refused: {refused.code}")

        # 5. Invoke each outlet the context holds, under a UCAN token scoped
        #    to that one Query outlet. Awaiting the handle drains the stream
        #    to its aggregated result.
        for outlet in await ctx.outlets.list():
            token = await scp.ucan_mint(
                ctx.context_id,
                operator.did,
                [Capability.outlet_query(outlet.outlet_id.raw)],
            )
            handle = ctx.outlets.invoke(
                outlet.outlet_id,
                '{"a": 7, "b": 3, "op": "mul"}',
                ucan_token=token.encoded,
            )
            aggregate = await handle
            print(f"  {outlet.name}: {aggregate.value}")

    print("\nOutlet operations complete.")


if __name__ == "__main__":
    asyncio.run(main())
