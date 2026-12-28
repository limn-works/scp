/**
 * Client-side ContentPath, MimeType and deploy_id validation (SCP-297).
 *
 * The TypeScript SDK refuses an invalid content path, MIME type or deploy ID
 * before any bridge call, with the verdict every SDK and `scp-protocol`'s
 * server-side validators give each case of
 * `tests/conformance/vectors/broadcast_content_inputs.json` (spec §18.11.9).
 */

import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  _validateContentPath,
  _validateDeployId,
  _validateMimeType,
  CONTENT_PATH_ERROR_CODE,
  type Context,
  DEPLOY_ID_ERROR_CODE,
  MIME_TYPE_ERROR_CODE,
} from "../src/context";
import { ValidationError } from "../src/errors";
import { SCP } from "../src/scp";
import { Node } from "../src/server";

interface InputCase {
  readonly input: string;
  readonly valid: boolean;
}

type Field = "content_path" | "mime_type" | "deploy_id";

interface InputTable {
  readonly codes: Record<Field, string>;
  readonly content_path: readonly InputCase[];
  readonly mime_type: readonly InputCase[];
  readonly deploy_id: readonly InputCase[];
}

const REPO = fileURLToPath(new URL("../../../", import.meta.url));
const TABLE = JSON.parse(
  readFileSync(join(REPO, "tests/conformance/vectors/broadcast_content_inputs.json"), "utf8"),
) as InputTable;

const FIELDS: Record<Field, { validate: (value: string) => void; code: string; name: string }> = {
  content_path: {
    validate: _validateContentPath,
    code: CONTENT_PATH_ERROR_CODE,
    name: "ContentPath",
  },
  mime_type: { validate: _validateMimeType, code: MIME_TYPE_ERROR_CODE, name: "MimeType" },
  deploy_id: { validate: _validateDeployId, code: DEPLOY_ID_ERROR_CODE, name: "deploy_id" },
};

const FIELD_NAMES = Object.keys(FIELDS) as Field[];

/** The error `fn` throws, or `undefined` when it returns. */
function thrown(fn: () => void): unknown {
  try {
    fn();
  } catch (err) {
    return err;
  }
  return undefined;
}

/** The error `promise` rejects with, or `undefined` when it resolves. */
async function rejected(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  return undefined;
}

function expectRefusal(err: unknown, code: string, name: string): void {
  expect(err).toBeInstanceOf(ValidationError);
  expect((err as ValidationError).code).toBe(code);
  expect((err as ValidationError).message).toContain(name);
}

describe("shared table of SDK inputs (SCP-297)", () => {
  it("names the SDK codes and holds valid and invalid cases for every field", () => {
    expect(TABLE.codes).toEqual({
      content_path: CONTENT_PATH_ERROR_CODE,
      mime_type: MIME_TYPE_ERROR_CODE,
      deploy_id: DEPLOY_ID_ERROR_CODE,
    });
    for (const field of FIELD_NAMES) {
      expect(new Set(TABLE[field].map((c) => c.valid))).toEqual(new Set([true, false]));
    }
  });

  for (const field of FIELD_NAMES) {
    const { validate, code, name } = FIELDS[field];
    TABLE[field].forEach((testCase, index) => {
      it(`${field} case ${index} is ${testCase.valid ? "accepted" : "refused"}`, () => {
        const err = thrown(() => validate(testCase.input));
        if (testCase.valid) {
          expect(err).toBeUndefined();
        } else {
          expectRefusal(err, code, name);
        }
      });
    });
  }
});

describe("inputs a JavaScript string can hold and the shared table cannot", () => {
  for (const field of FIELD_NAMES) {
    const { validate, code, name } = FIELDS[field];

    it(`${field}: a lone surrogate is refused with the field's code`, () => {
      const value = field === "content_path" ? "/a\ud800b" : "a\ud800b";
      const err = thrown(() => validate(value));
      expectRefusal(err, code, name);
      expect((err as ValidationError).message).toContain("U+D800");
    });

    it(`${field}: a surrogate pair is not a lone surrogate`, () => {
      const value = field === "content_path" ? "/a\u{1F600}b" : "a\u{1F600}b";
      const err = thrown(() => validate(value));
      if (field === "content_path") {
        expect(err).toBeUndefined();
      } else {
        expect((err as ValidationError).message).not.toContain("surrogate");
      }
    });

    it(`${field}: a non-string is refused with SCP-VALID-7005`, () => {
      const err = thrown(() => validate(42 as unknown as string));
      expectRefusal(err, "SCP-VALID-7005", name);
    });
  }
});

/**
 * A `this` for an SDK method that is not an `SCP` or a `Node`: reading one of
 * their private fields throws `TypeError`, so a call that got past validation
 * to the bridge fails the assertion on `ValidationError`.
 */
const NO_BRIDGE = {};

const REFUSED_ASSETS = [
  { path: "/a/../b", contentType: "text/html", deployId: null, code: CONTENT_PATH_ERROR_CODE },
  { path: "/a", contentType: "text/html\r\nX: 1", deployId: null, code: MIME_TYPE_ERROR_CODE },
  { path: "/a", contentType: "text/html", deployId: "bad id", code: DEPLOY_ID_ERROR_CODE },
];

describe("SDK calls refuse invalid input before any bridge call", () => {
  for (const { path, contentType, deployId, code } of REFUSED_ASSETS) {
    it(`broadcastPublishAsset and broadcastPublishAssets refuse with ${code}`, async () => {
      const asset = { path, contentType, body: [] };
      const one = await rejected(
        SCP.prototype.broadcastPublishAsset.call(
          NO_BRIDGE,
          {} as Context,
          "did:dht:author",
          asset,
          deployId,
        ),
      );
      expect(one).toBeInstanceOf(ValidationError);
      expect((one as ValidationError).code).toBe(code);
      const batch = await rejected(
        SCP.prototype.broadcastPublishAssets.call(
          NO_BRIDGE,
          {} as Context,
          "did:dht:author",
          [asset],
          deployId,
        ),
      );
      expect(batch).toBeInstanceOf(ValidationError);
      expect((batch as ValidationError).code).toBe(code);
    });
  }

  it("commitDeploy and rollbackDeploy refuse an invalid deploy ID with SCP-VALID-7502", async () => {
    for (const call of [
      Node.prototype.commitDeploy.call(NO_BRIDGE, "ctx", "bad id"),
      Node.prototype.rollbackDeploy.call(NO_BRIDGE, "ctx", "bad id"),
    ]) {
      const err = await rejected(call);
      expect(err).toBeInstanceOf(ValidationError);
      expect((err as ValidationError).code).toBe(DEPLOY_ID_ERROR_CODE);
    }
  });

  it("enableSiteProjection refuses an invalid index path with SCP-VALID-7500", async () => {
    const err = await rejected(
      Node.prototype.enableSiteProjection.call(NO_BRIDGE, "ctx", "open", {
        hostname: "site.example.com",
        indexPath: "/a/../index.html",
      }),
    );
    expect(err).toBeInstanceOf(ValidationError);
    expect((err as ValidationError).code).toBe(CONTENT_PATH_ERROR_CODE);
  });
});
