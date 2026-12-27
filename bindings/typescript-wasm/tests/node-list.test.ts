/**
 * The node-list wrappers of {@link ScpBrowserClient} over the real wasm
 * (`09-security-model.md` §9.6.3, §9.6.4): one test per wrapper. The build
 * under test carries no `NODE_LIST_POINTER`, so the refresh resolves to
 * `null` and no list is held.
 */

import { beforeAll, expect, test } from "bun:test";
import { encode } from "@msgpack/msgpack";
import {
  InMemoryStorage,
  nodePageDeadlineMs,
  ScpBrowserClient,
  ValidationError,
} from "../src/index";
import { loadRealWasm } from "./support/load-wasm";
import { stubCustody, stubNodeSockets } from "./support/stubs";

const DID = "did:key:z6MkNodeListWrapperFixtureAAAAAAAAAAAAAAAA";

function client(): ScpBrowserClient {
  return ScpBrowserClient.create({
    custody: stubCustody(DID),
    storage: new InMemoryStorage(),
    socket: { send: () => {} },
    nodeSockets: stubNodeSockets(),
  });
}

beforeAll(async () => {
  await loadRealWasm();
});

test("refreshNodeList resolves to null on a build with no pointer", async () => {
  expect(await client().refreshNodeList()).toBeNull();
});

test("nodeList is undefined while no list is held", () => {
  expect(client().nodeList).toBeUndefined();
});

test("handleNodeFrame takes a node frame and refuses bytes that are not one", () => {
  const c = client();
  expect(() => c.handleNodeFrame(1n, encode({ op: "PONG", ts: 1 }))).not.toThrow();
  let caught: unknown;
  try {
    c.handleNodeFrame(1n, new Uint8Array([0xff, 0x00]));
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(ValidationError);
  expect((caught as ValidationError).code).toBe("SCP-VALID-7028");
});

test("nodeSocketEnded takes closed and timeout", () => {
  const c = client();
  expect(() => c.nodeSocketEnded(1n, "closed")).not.toThrow();
  expect(() => c.nodeSocketEnded(2n, "timeout")).not.toThrow();
});

test("nodePageDeadlineMs is the resolution source deadline in milliseconds", () => {
  expect(nodePageDeadlineMs()).toBe(30_000);
});
