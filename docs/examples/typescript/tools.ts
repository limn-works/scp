/**
 * Outlet registration and invocation within a context.
 *
 * Demonstrates defining a query outlet with JSON schemas and test vectors,
 * the `ctx.outlets.register` call, and invoking each outlet the context
 * holds under a UCAN that grants the call. No outlet Commit can be built
 * until SCP-342, so `register` refuses with `SCP-OUTLET-6036` and the
 * example prints that code; `ctx.outlets.list()` then lists the outlets the
 * context does hold.
 *
 * The caller passes a `KeyCustodyProvider`, which is how the `"os_keystore"`
 * custody request of spec `03-identity.md` §3.2.2 reaches a host key store.
 *
 * Prerequisites:
 *   bun add @limn-works/scp-ts
 *
 * Usage:
 *   import { toolsExample } from "./tools";
 *   await toolsExample(operatorProvider, process.env.SCP_STORAGE_PASSPHRASE);
 */

import {
  Capabilities,
  type ContextParams,
  defineOutletDefinition,
  type KeyCustodyProvider,
  type OutletDefinition,
  OutletError,
  outletQuery,
  SCP,
} from "@limn-works/scp-ts";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * Read a field the native result object exposes, rejecting any other shape.
 * `ucanMint` types its result as `unknown`.
 */
function field(value: unknown, name: string): unknown {
  if (typeof value !== "object" || value === null || !(name in value)) {
    throw new TypeError(`result has no ${name} field`);
  }
  return (value as Record<string, unknown>)[name];
}

function stringField(value: unknown, name: string): string {
  const v = field(value, name);
  if (typeof v !== "string") throw new TypeError(`${name} is not a string`);
  return v;
}

export async function toolsExample(
  operatorProvider: KeyCustodyProvider,
  storagePassphrase: string,
): Promise<void> {
  const scp = new SCP({
    storage: { type: "sqlite", path: "./scp-tools", passphrase: storagePassphrase },
  });
  try {
    // 1. Create an identity for the outlet operator.
    const operator = await scp.identityCreateWithCustody(operatorProvider);
    console.log(`Operator DID: ${operator.did}`);

    // 2. Create a context whose ceiling allows registering outlets and
    //    calling query outlets.
    const params: ContextParams = {
      ceiling: [
        Capabilities.MESSAGES_READ,
        Capabilities.MESSAGES_WRITE,
        Capabilities.OUTLET_REGISTER,
        Capabilities.OUTLET_QUERY_ALL,
      ],
      memoryScope: "ephemeral",
      mode: "Encrypted",
      governance: { model: "single_admin" },
      epochRetention: 8,
      outletRegistrationPolicy: { rules: [] },
    };
    const ctx = await scp.contextCreate(operator, params);
    console.log(`Context: ${ctx.contextId}`);

    // 3. Define a calculator. defineOutletDefinition validates the required
    //    fields; a query outlet is read-only and never billed.
    const calculator: OutletDefinition = defineOutletDefinition({
      name: "calculator",
      description: "A simple arithmetic calculator",
      kind: "Query",
      // The calculator reads no context content, exercises no capability
      // through the invoker's handle, and has no message catalog.
      readsContext: new Set(),
      declaredCapabilities: [],
      messageCatalog: [],
      // The SHA-256 of the artifact that implements the outlet; this example
      // is its own implementation.
      implementationHash: new Uint8Array(
        createHash("sha256").update(readFileSync(fileURLToPath(import.meta.url))).digest(),
      ),
      inputSchema: {
        type: "object",
        properties: {
          a: { type: "number" },
          b: { type: "number" },
          op: { type: "string", enum: ["add", "sub", "mul"] },
        },
        required: ["a", "b", "op"],
      },
      outputSchema: {
        type: "object",
        properties: {
          result: { type: "number" },
        },
        required: ["result"],
      },
      operator: operator.did,
      testVectors: [
        {
          input: { a: 2, b: 3, op: "add" },
          expectedOutput: { result: 5 },
          description: "2 + 3 = 5",
        },
        {
          input: { a: 7, b: 3, op: "mul" },
          expectedOutput: { result: 21 },
          description: "7 * 3 = 21",
        },
      ],
    });
    console.log(`\nOutlet defined: ${calculator.name}`);
    console.log(`  Description: ${calculator.description}`);

    // 4. Register the outlet. The bridge validates the definition, then
    //    refuses with SCP-OUTLET-6036: no outlet Commit can be built until
    //    SCP-342.
    try {
      const outletId = await ctx.outlets.register(calculator);
      console.log(`  Registered with ID: ${outletId}`);
    } catch (err) {
      if (!(err instanceof OutletError)) throw err;
      console.log(`  Registration refused: ${err.code}`);
    }

    // 5. Invoke each outlet the context holds, under a UCAN that grants
    //    calling that one query outlet. Awaiting the handle drains the
    //    stream to its aggregated result.
    for (const outlet of await ctx.outlets.list()) {
      const ucan = await scp.ucanMint(ctx, operator.did, [outletQuery(outlet.outletId)]);
      const ucanToken = stringField(ucan, "encoded");
      const result = await ctx.outlets.invoke(outlet.outletId, '{"a": 7, "b": 3, "op": "mul"}', {
        ucanToken,
      });
      console.log(`  ${outlet.name}: ${JSON.stringify(result.value)}`);
    }

    // 6. Close the context.
    await scp.contextClose(ctx, operator.did);
    console.log("\nOutlet operations complete.");
  } finally {
    await scp.shutdown();
  }
}
