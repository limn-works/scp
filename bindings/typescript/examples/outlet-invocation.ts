/**
 * Outlet invocation demo.
 *
 * Starts an in-memory relay via the caller-owned `SCP`, creates an
 * identity, creates a context with outlet capabilities, registers an outlet
 * with test vectors, mints a UCAN token, invokes the outlet with
 * authorization, and reports the result.
 *
 * Post-Phase-4 (ADR-048): all bridge operations route through an
 * explicit `SCP` instance. The free-function `mintUcan` and the static
 * `Relay.startInMemory()` factory were removed — use
 * `scp.relayStartInMemory()` and `scp.ucanMint(...)`.
 *
 * Run it as the "Running the examples" section of ../README.md describes.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  SCP,
  type OutletDefinition,
  type UcanToken,
  defineOutletDefinition,
  outletId,
} from "../src/index";

async function main(): Promise<void> {
  const scp = new SCP({ storage: { type: "in_memory" } });
  let relay: Awaited<ReturnType<SCP["relayStartInMemory"]>> | null = null;
  try {
    // 1. Start an in-memory relay.
    relay = await scp.relayStartInMemory();
    console.log(`Relay listening at ${relay.relayUrl}`);

    // 2. Create an identity.
    const identity = await scp.identityCreate("encrypted_file");
    console.log(`Identity DID: ${identity.did}`);

    // 3. Wire the bridge's transport to the relay.
    await scp.configureRelayTransport(relay.relayUrl, identity.did);

    // 4. Define an outlet with test vectors.
    const weatherOutlet: OutletDefinition = defineOutletDefinition({
      name: "weather",
      description: "Get current weather for a city",
      kind: "Action",
      readsContext: new Set(),
      declaredCapabilities: [],
      messageCatalog: [],
      // The SHA-256 of the artifact that implements the outlet: this file.
      implementationHash: new Uint8Array(
        createHash("sha256").update(readFileSync(fileURLToPath(import.meta.url))).digest(),
      ),
      inputSchema: {
        type: "object",
        properties: { city: { type: "string" } },
        required: ["city"],
      },
      outputSchema: {
        type: "object",
        properties: {
          tempC: { type: "number" },
          condition: { type: "string" },
        },
      },
      operator: identity.did,
      testVectors: [
        {
          input: { city: "Berlin" },
          expectedOutput: { tempC: 18, condition: "cloudy" },
          description: "Berlin weather lookup",
        },
      ],
    });

    // 5. Create a context with outlet capabilities.
    const ctx = await scp.contextCreate(
      identity,
      {
        ceiling: ["messages:read", "messages:write", "outlet:call:*", "outlet:register"],
        memoryScope: "ephemeral",
        governance: { model: "single_admin" },
        epochRetention: 8,
        outletRegistrationPolicy: { rules: [] },
      },
    );
    console.log(`Context created: ${ctx.contextId}`);

    // 6. Register the outlet.
    // Today this rejects with SCP-OUTLET-6036: no outlet Commit can be built
    // and no operator signature verified until SCP-342.
    const registered = await ctx.outlets.register(weatherOutlet);
    console.log(`Registered outlet: ${registered}`);

    // 7. Mint a UCAN token for outlet invocation.
    const ucan = (await scp.ucanMint(ctx, identity.did, ["outlet_call:*"])) as UcanToken;
    console.log(`UCAN minted: ${ucan.id}`);

    // 8. Invoke the outlet with the UCAN token.
    try {
      const result = await ctx.outlets.invoke(
        outletId("weather"),
        JSON.stringify({ city: "Berlin" }),
        { ucanToken: ucan.encoded },
      );
      console.log("Weather result:", result);
    } catch (err) {
      console.log("Outlet invocation result:", err);
    }

    // 9. Cleanup.
    await scp.contextClose(ctx, identity.did);
    console.log("Context closed");
  } finally {
    if (relay !== null) {
      await relay.shutdown();
    }
    await scp.shutdown(5);
    console.log("Demo complete");
  }
}

main().catch((error: unknown) => {
  console.error("Demo failed:", error);
  process.exit(1);
});
