"""Outlet invocation demo.

Starts an in-memory relay, creates an identity, creates a context with
outlet capabilities, mints a UCAN token for authorization, invokes the
outlet, and verifies the result.

Phase 4 PR 5 (#1549) moved every operation onto :class:`SCP` — see
:meth:`SCP.relay_start_in_memory`, :meth:`SCP.transport_connect`,
:meth:`SCP.identity_create`, :meth:`SCP.context_create`,
:meth:`SCP.ucan_mint`, and :meth:`SCP.context_close`. The invocation is
``ctx.outlets.invoke``, the context's outlet namespace (SCP-OUT-006).

Requires a built native extension (``maturin develop --release``).
"""

import asyncio

from scp_sdk import SCP, OutletId
from scp_sdk.outlets import OutletRegistrationPolicy
from scp_sdk.types import Capability, CustodyType, MemoryScope


async def main() -> None:
    with SCP(storage={"type": "in_memory"}) as scp:
        # 1. Start an in-memory relay.
        relay = await scp.relay_start_in_memory()
        print(f"Relay listening at {relay.relay_url}")

        # 1b. Connect transport to the relay.
        await scp.transport_connect(relay.relay_url)

        # 2. Create an identity.
        identity = await scp.identity_create(CustodyType.ENCRYPTED_FILE)
        print(f"Identity DID: {identity.did}")

        # 3. Create a context with outlet capabilities.
        ctx = await scp.context_create(
            identity.did,
            {
                "ceiling": [
                    Capability.MESSAGES_READ.value,
                    Capability.MESSAGES_WRITE.value,
                    Capability.OUTLET_CALL_ALL.value,
                    Capability.OUTLET_REGISTER.value,
                ],
                "memory_scope": MemoryScope.EPHEMERAL.value,
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
            },
        )
        print(f"Context created: {ctx.context_id}")

        try:
            # 4. Mint a UCAN token authorizing outlet invocation.
            ucan_token = await scp.ucan_mint(
                ctx.context_id,
                identity.did,
                ["outlet:call:*"],
            )
            print(f"UCAN minted: {ucan_token.token_id}")

            # 5. Invoke the outlet (requires a UCAN token) and await the
            #    aggregate of its stream.
            try:
                handle = ctx.outlets.invoke(
                    OutletId("weather"),
                    '{"city": "Berlin"}',
                    ucan_token=ucan_token.encoded,
                )
                result = await handle
                print(f"Weather result: {result.value}")
            except Exception as exc:
                # Outlet invocation may fail without a registered outlet handler.
                print(f"Outlet invocation result: {exc}")

            # 6. Cleanup.
            await scp.context_close(ctx, identity.did)
            print("Context closed")
        finally:
            await relay.shutdown()

    print("Demo complete")


if __name__ == "__main__":
    asyncio.run(main())
