/**
 * The create params member `nodeList` and the read `contextNodeList`: spec 05
 * §5.12.3.5 (the genesis member), §5.13.3 (the governance-state field), spec
 * 09 §9.6.3 "The record" (the rules a list meets), and
 * `.docs/standards/sdk-common.md` §A node list in the create params.
 *
 * The mock layer checks what crosses the bridge; the real-addon layer founds
 * contexts and reads the list back.
 */

import { afterEach, describe, expect, test } from "bun:test";
import { type ScpError, ValidationError } from "../src/errors";
import { SCP } from "../src/scp";
import type { ContextNodeList, ContextParams } from "../src/types";
import { createInMemoryIdentity } from "./harness-custody";
import { mockContext, mountMockScp } from "./mock-bridge";
import { napiSuite } from "./napi-guard";

const LIST: ContextNodeList = {
  entries: [
    "wss://node00.example.com/scp/v1",
    "wss://node01.example.com/scp/v1",
    "wss://node02.example.com/scp/v1",
  ],
  bootstrap: ["ws://8.8.8.1/scp/v1"],
};

function params(nodeList: ContextNodeList | null | undefined): ContextParams {
  const base: ContextParams = {
    ceiling: ["messages:read"],
    memoryScope: "ephemeral",
    governance: { model: "single_admin" },
    epochRetention: 8,
    outletRegistrationPolicy: { rules: [] },
  };
  return nodeList === undefined ? base : { ...base, nodeList };
}

describe("nodeList crosses the bridge as written", () => {
  let cleanup: (() => Promise<void>) | undefined;
  afterEach(async () => {
    await cleanup?.();
    cleanup = undefined;
  });

  test("contextCreate sends nodeList as the object of entries and bootstrap", async () => {
    const { scp, native } = mountMockScp();
    cleanup = () => scp.shutdown(0);
    native.__stub("contextCreate", () => Promise.resolve({ contextId: "ctx-node-list" }));
    native.__stub("identityCreate", () =>
      Promise.resolve({ did: "did:dht:z6MkCreator", custodyType: "in_memory" }),
    );
    const identity = await createInMemoryIdentity(scp);
    await scp.contextCreate(identity, params(LIST));
    const sent = JSON.parse(native.__lastCall("contextCreate")?.args[1] as string);
    expect(sent.nodeList).toEqual(LIST);

    await scp.contextCreate(identity, params(null));
    expect(JSON.parse(native.__lastCall("contextCreate")?.args[1] as string).nodeList).toBeNull();
  });

  test("contextNodeList maps an absent list to null", async () => {
    const { scp, native } = mountMockScp();
    cleanup = () => scp.shutdown(0);
    native.__stub("contextNodeList", () =>
      Promise.resolve({ genesis: LIST, paramsHash: "ab".repeat(32) }),
    );
    const read = await scp.contextNodeList(mockContext(scp));
    expect(read).toEqual({ genesis: LIST, inForce: null, paramsHash: "ab".repeat(32) });
  });
});

const suite = await napiSuite(() => {
  const probe = new SCP({ storage: { type: "in_memory" } });
  probe.shutdown(1).catch(() => {});
});

suite.describe("a node list founds a context (real NAPI)", () => {
  test("a supplied list is committed and read back; none holds null", async () => {
    const scp = new SCP({ storage: { type: "in_memory" } });
    try {
      const creator = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(creator, params(LIST));
      const read = await scp.contextNodeList(ctx);
      expect(read.genesis).toEqual(LIST);
      expect(read.inForce).toEqual(LIST);
      expect(read.paramsHash).toMatch(/^[0-9a-f]{64}$/);

      const plain = await scp.contextCreate(creator, params(undefined));
      const none = await scp.contextNodeList(plain);
      expect(none.genesis).toBeNull();
      expect(none.inForce).toBeNull();
    } finally {
      await scp.shutdown(1000).catch(() => {});
    }
  });

  test("a list that breaks a rule is refused with its code", async () => {
    const scp = new SCP({ storage: { type: "in_memory" } });
    try {
      const creator = await createInMemoryIdentity(scp);
      const cases: readonly (readonly [ContextNodeList, string])[] = [
        [{ entries: LIST.entries.slice(0, 2), bootstrap: LIST.bootstrap }, "SCP-VALID-7160"],
        [{ entries: LIST.entries, bootstrap: ["wss://boot.example.com/scp/v1"] }, "SCP-VALID-7165"],
      ];
      for (const [list, code] of cases) {
        const err = await scp.contextCreate(creator, params(list)).catch((e: unknown) => e);
        expect(err).toBeInstanceOf(ValidationError);
        expect((err as ScpError).code).toBe(code);
      }
    } finally {
      await scp.shutdown(1000).catch(() => {});
    }
  });

  test("a malformed list is refused with SCP-VALID-7000", async () => {
    const scp = new SCP({ storage: { type: "in_memory" } });
    try {
      const creator = await createInMemoryIdentity(scp);
      const loneSurrogate = `${LIST.entries[0]}\ud800`;
      const malformed: readonly unknown[] = [
        { entries: [loneSurrogate, ...LIST.entries.slice(1)], bootstrap: LIST.bootstrap },
        { entries: LIST.entries, bootstrap: LIST.bootstrap, extra: [] },
        { entries: LIST.entries.join(","), bootstrap: LIST.bootstrap },
      ];
      for (const nodeList of malformed) {
        const err = await scp
          .contextCreate(creator, { ...params(undefined), nodeList } as ContextParams)
          .catch((e: unknown) => e);
        expect(err).toBeInstanceOf(ValidationError);
        expect((err as ScpError).code).toBe("SCP-VALID-7000");
      }
    } finally {
      await scp.shutdown(1000).catch(() => {});
    }
  });

  test("a create that names a templateId and carries a list is refused with SCP-VALID-7000", async () => {
    const scp = new SCP({ storage: { type: "in_memory" } });
    try {
      const creator = await createInMemoryIdentity(scp);
      const templated = { ...params(LIST), templateId: "GroupDiscussion" } as ContextParams;
      const err = await scp.contextCreate(creator, templated).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ValidationError);
      expect((err as ScpError).code).toBe("SCP-VALID-7000");
    } finally {
      await scp.shutdown(1000).catch(() => {});
    }
  });
});
