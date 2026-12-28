# TypeScript Standards

TypeScript coding standards, toolchain, and CI for the SCP TypeScript SDK. References `sdk-common.md` for cross-language invariants and `conventions.md` for git/branch conventions. See `.docs/scaffold/typescript.md` for package structure, build configuration, and type definitions.

## Toolchain

| Tool | Version | Purpose |
|------|---------|---------|
| TypeScript | 7.1 | Language. `package.json` names it `typescript-7`, whose `tsc` runs `bun run check`. TypeScript 7 ships no compiler API, so the `typescript` entry installs `@typescript/typescript6`, which tsup, typedoc and the source-reading tests load. |
| Bun | latest | Primary runtime (development, testing, scripting) |
| Node.js | 22 LTS | Secondary runtime (compatibility target) |
| tsc | (bundled) | Type checker |
| Biome | 2.6 | Linter + formatter (replaces ESLint + Prettier) |
| bun:test | (built-in) | Test framework (Bun's built-in runner) |
| tsup | 9.0 | Bundler (ESM + CJS output) |

### Native addon and OpenSSL

Each prebuilt npm addon (`scp-ffi-napi`) for a Linux or Windows target embeds an OpenSSL compiled from source (`scp-ffi-napi/vendored-openssl`) that SQLCipher uses; a macOS addon's SQLCipher uses CommonCrypto. An addon loads no `libcrypto` or `libssl` and exports no OpenSSL symbol. `sdk-common.md` §OpenSSL in Prebuilt Client Artifacts states that rule for every client artifact, and its reason and cost.

## Biome Configuration

```json
{
  "$schema": "https://biomejs.dev/schemas/latest/schema.json",
  "linter": {
    "enabled": true,
    "rules": {
      "preset": "recommended",
      "complexity": { "noExcessiveCognitiveComplexity": { "level": "error", "options": { "maxAllowedComplexity": 25 } } },
      "suspicious": { "noExplicitAny": "error" },
      "style": { "useConst": "error", "noNonNullAssertion": "error" }
    }
  },
  "formatter": {
    "indentStyle": "space",
    "indentWidth": 2,
    "lineWidth": 100
  }
}
```

## Code Style

### Strict types

- `strict: true` in tsconfig — no implicit `any`, strict null checks, strict property initialization
- `noExplicitAny` in Biome — `any` is a lint error, use `unknown` and narrow
- `exactOptionalPropertyTypes` — distinguish `undefined` from missing
- `noUncheckedIndexedAccess` — array/object indexing returns `T | undefined`

### Resource management

Use ECMAScript Explicit Resource Management (`Symbol.dispose` / `Symbol.asyncDispose`). Note: `await using` requires `--experimental-explicit-resource-management` flag on Node.js < 24. Bun supports it natively.

```typescript
class Context implements AsyncDisposable {
  async [Symbol.asyncDispose](): Promise<void> {
    if (this.state === "active") {
      await this.leave();
    }
  }
}

// Usage
await using ctx = await Context.create({ ... });
// ctx is automatically disposed when scope exits
```

### Async patterns

All I/O operations return `Promise<T>`. Streaming uses `AsyncIterable<T>`:

```typescript
// I/O operations return promises
async send(message: string | Uint8Array): Promise<void>;

// Streaming results use async iterables
async *receive(): AsyncIterable<Message>;
```

### Enum members of a name-bound enumeration

A name-bound enumeration is one `09-security-model.md` §9.7.4.2's definitions state the criterion for: its type name and every variant name are identical in every SDK binding. `.docs/standards/conventions.md`'s naming table carries the one mapping that decides the spelling, and this section shows what a TypeScript author writes under it: **an enum member whose name and whose string value are both the specification's own spelling**, and neither `camelCase`, nor `SCREAMING_SNAKE_CASE`, nor a bare string-literal union:

```ts
export enum HeadProvenance {
  FloorRead = "FloorRead",
  SingleNode = "SingleNode",
}
```

TypeScript fixes no single convention for enum members, so a rule naming none would leave `FloorRead`, `floorRead`, `FLOOR_READ` and the string-literal union `'FloorRead'` all defensible for one variant, and a conformance fixture comparing a variant across languages would compare two strings. Writing the member's name and its value as one spelling makes the value a TypeScript author serializes identical to the name a Rust author matches on.

### Naming

- Types/interfaces/classes: `PascalCase`
- Functions/methods/properties: `camelCase`
- Constants: `SCREAMING_SNAKE_CASE`
- Files: `kebab-case.ts`
- Test files: `kebab-case.test.ts`

## Testing

### bun:test

```typescript
// tests/identity.test.ts
import { describe, expect, it } from "bun:test";
import { type CustodyType, SCP, ValidationError } from "../src/index.js";
// In-memory custody is a testing-addon affordance outside `CustodyType`
// (03-identity.md §3.2.2); tests reach it only through this helper.
import { createInMemoryIdentity } from "./harness-custody";
import { encryptedTestStorage, signers, testIdentityConfig } from "./harness-instance";

describe("Identity", () => {
  it("creates an identity with a 32-byte identifier", async () => {
    // The instance storage is encrypted (ADR-052 acceptance criterion 9).
    const scp = new SCP(encryptedTestStorage());
    const identity = await createInMemoryIdentity(scp);
    // 09-security-model.md §9.7.4.2 R13
    expect(identity.identifier).toHaveLength(32);
  });

  it("rejects a custody request outside the vocabulary", async () => {
    const scp = new SCP(encryptedTestStorage());
    const config = { ...testIdentityConfig(), custody: "invalid" as CustodyType };
    await expect(scp.identityCreate(config, signers))
      .rejects.toThrow(ValidationError);
  });
});
```

### Test naming

Format: `{action} {condition or expected result}` in natural English.

### Conformance tests

```typescript
// tests/conformance/conformance.test.ts
import { describe, it, expect } from "bun:test";
import fixtures from "../../../tests/conformance/identity.json";

describe("conformance", () => {
  for (const fixture of fixtures) {
    it(fixture.description, async () => {
      const result = await runOperation(fixture.operation, fixture.input);
      assertMatches(result, fixture.expected);
    });
  }
});
```

## CI Commands

```bash
# Type check
bunx tsc --noEmit

# Lint + format check
bunx biome check src/ tests/

# Format (write)
bunx biome format --write src/ tests/

# Test
bun test

# Build
bun run build

# Build napi (Bun/Node target)
cd crates/scp-ffi/napi && napi build --release
```

## CI Matrix

`.github/workflows/ci.yml` and `.github/workflows/build-matrix.yml` are the record of which jobs run for this SDK, on which runners, and on which trigger. Read the workflow before you state that a check exists: this file lists no jobs, so that no table here can name a job the workflows do not contain.
