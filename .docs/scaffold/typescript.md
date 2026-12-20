# TypeScript SDK Scaffold

> Source of truth: .docs/specs/, .docs/sketch.md, .docs/adrs/. This file is downstream of those documents.

Build blueprint for the SCP TypeScript SDK: package structure, the napi-rs in-process bridge, build configuration, and type definitions. See `.docs/standards/typescript.md` for coding standards (Biome config, style rules, testing, CI).

## Package Layout

```
bindings/typescript/
  package.json
  tsconfig.json
  biome.json
  tsup.config.ts
  src/
    index.ts                  # Re-exports: Identity, Context, ScpError, etc.
    identity.ts               # Identity class
    context.ts                # Context class, Membership, resource management
    tools.ts                  # ToolDefinition, TestVector interfaces
    trust.ts                  # evaluateTrust(), TrustEvaluation
    event-log.ts              # EventLog class, Event, Proof, Checkpoint
    errors.ts                 # Error hierarchy (ScpError -> subtypes)
    transport.ts              # TransportConfig, relay connection helpers
    types.ts                  # Shared types: Message, Provenance, Capability
    ucan.ts                   # UCAN validate(), mint(), revoke(), delegate()
    mcp.ts                    # serveMcp(), McpClient
    internal/
      native.ts              # napi-rs native addon binding (Bun/Node)
      bridge.ts               # Bridge module exposing the napi-rs backend
  tests/
    identity.test.ts
    context.test.ts
    tools.test.ts
    ucan.test.ts
    transport.test.ts
    event-log.test.ts
    mcp.test.ts
    conformance/
      conformance.test.ts     # Cross-language conformance test runner
  dist/                       # Build output (gitignored)
    index.js                  # ESM bundle
    index.cjs                 # CJS bundle
    index.d.ts                # Type declarations
```

## In-Process Architecture

The TypeScript SDK runs the protocol engine **in-process on every tier**, via a per-tier FFI mechanism, delivered as two npm packages (ADR-057 and its 2026-07-15 amendment):

| Target | FFI mechanism | Runtime | Package | Use case |
|--------|--------------|---------|---------|----------|
| **Bun/Node** | napi-rs (native addon) | Bun, Node.js | `@limn-works/scp-ts` | Server-side agents, CLI tools, MCP servers (full capability) |
| **Browser/edge** | wasm-bindgen (`scp-client-wasm`) | Browser, Deno, Workers, edge | `@limn-works/scp-ts-wasm` | In-tab SCP participant, keys on-device (participant subset) |

Browser/edge clients **do** run the protocol in-process. Per **ADR-057** (which amends ADR-055's browser-deployment conclusion), a browser client runs the full participant protocol **in-tab** over `scp-client-wasm` — MLS group state, seal/open, and event-log leaves execute locally, with the identity signing key and MLS group secrets held **on-device**; the server is untrusted and never holds key material or plaintext. This is **not** a remote thin client: there is a real in-browser protocol engine. The wasm tier is a capability **subset** — governance, economy, saga coordination, media, and broadcast hosting stay node-side behind the `scp-runtime` scope fence — so tier selection is an explicit install choice (`@limn-works/scp-ts-wasm`), with no transparent native→wasm fallback. The `@limn-works/scp-ts` package is the NAPI-backed native tier. (ADR-055's removal of the WASM **bridge** stands; ADR-057 revises only its "browser = remote thin client, no in-browser execution" conclusion.)

### Bridge module

The public API is identical for application code; application code never imports from `internal/`.

### napi-rs binding (Bun/Node)

```
crates/scp-ffi/napi/
  Cargo.toml
  src/lib.rs                # #[napi] annotated functions + structs
  package.json              # napi-rs build output metadata
```

Produces a `.node` native addon loaded at runtime, with direct memory access.

## package.json

```json
{
  "name": "@limn-works/scp-ts",
  "version": "0.1.0",
  "type": "module",
  "main": "./dist/index.cjs",
  "module": "./dist/index.js",
  "types": "./dist/index.d.ts",
  "exports": {
    ".": {
      "import": "./dist/index.js",
      "require": "./dist/index.cjs",
      "types": "./dist/index.d.ts"
    }
  },
  "files": ["dist/", "README.md", "LICENSE"],
  "scripts": {
    "build": "tsup",
    "check": "tsc --noEmit",
    "lint": "biome check src/ tests/",
    "format": "biome format --write src/ tests/",
    "test": "bun test"
  },
  "engines": {
    "node": ">=22",
    "bun": ">=1.0"
  },
  "devDependencies": {
    "typescript": "^5.7.0",
    "@biomejs/biome": "latest",
    "tsup": "latest"
  }
}
```

## tsconfig.json

```json
{
  "compilerOptions": {
    "target": "ESNext",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "exactOptionalPropertyTypes": true,
    "noImplicitReturns": true,
    "noFallthroughCasesInSwitch": true,
    "isolatedModules": true,
    "declaration": true,
    "declarationMap": true,
    "sourceMap": true,
    "outDir": "dist",
    "rootDir": "src"
  },
  "include": ["src/**/*.ts"],
  "exclude": ["node_modules", "dist"]
}
```

## tsup Configuration

```typescript
// tsup.config.ts
import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm", "cjs"],
  dts: true,
  sourcemap: true,
  clean: true,
  target: "esnext",
  splitting: false,
});
```

## Node and identity types

Every identity operation is a method on one `SCP` instance or on an `Identity` it returns, because the instance's Supervisor owns the identity store and the node network (`03-identity.md` §3.10.10). No free `Identity.create` exists.

| Concept | TypeScript |
|---------|------------|
| Create an identity | `scp.identityCreate(config, signers)`, returning `Created` |
| Canonical node URL, validated at construction | `NodeUrl` |
| A context's node address, read-only: `url` and optional `bridge` | `NodeAddress` |
| The accepted node list, read-only: `entries` and `nodeListSequence` | `AcceptedNodeList` |
| Read the accepted node list, `null` where the instance holds none | `scp.identityNodeList()` |
| Witness choice, name-bound | `{ kind: "CommunityDefault" }`, `{ kind: "Designated", witnesses }`, `{ kind: "NoWitness" }` |
| One identity's handle, returned by `scp.identityCreate` (as `Created.identity`) and `scp.identityLoad` | `Identity` |

## Error Handling

```typescript
export class ScpError extends Error {
  constructor(
    message: string,
    readonly code: string,  // e.g., "SCP-CTX-2001"
  ) {
    super(message);
    this.name = "ScpError";
  }
}

export class IdentityError extends ScpError { name = "IdentityError" as const; }
export class ContextError extends ScpError { name = "ContextError" as const; }
export class UcanPermissionError extends ScpError { name = "UcanPermissionError" as const; }
export class CryptoError extends ScpError { name = "CryptoError" as const; }
export class TransportError extends ScpError { name = "TransportError" as const; }
export class ToolError extends ScpError { name = "ToolError" as const; }
export class ValidationError extends ScpError { name = "ValidationError" as const; }
```

## Interfaces

```typescript
interface ContextParams {
  ceiling: string[];
  tools?: ToolDefinition[];
  roles?: Record<string, string[]>;
  ttl?: number;           // seconds
  memoryScope?: "ephemeral" | "summary" | "full";
  governance?: "single_admin";
}

interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;   // JSON Schema
  outputSchema: Record<string, unknown>;  // JSON Schema
  operator: string;                               // identifier text (03-identity.md §3.1)
  kind: OutletKind;                               // Query or Action (§5.4.2)
  readsContext: ReadonlySet<OutletReadArea>;      // areas the executor reads (§5.4.1)
  declaredCapabilities: readonly string[];        // §5.3.1 names, no repeats
  messageCatalog: readonly OutletMessageTemplate[];
  implementationHash: Uint8Array;                 // 32-byte SHA-256 (§5.4.1)
  testVectors?: TestVector[];
}

interface Message {
  senderIdentifier: Uint8Array;
  content: string | Uint8Array;
  timestamp: number;
  sequence: number;
  contextId: string;
  provenance?: Provenance;
}
```

## npm Publishing

Published as **two** npm packages (ADR-057 two-package delivery; the `package.json` above is the native base package):

- **`@limn-works/scp-ts`** (native base) — shared core + NAPI-backed full-capability `ScpClient`. Includes:
  - ESM + CJS bundles (via tsup)
  - Type declarations (`.d.ts`)
  - Pre-built native addon for Bun/Node (platform-specific optionalDependencies)
- **`@limn-works/scp-ts-wasm`** (browser/edge tier) — shared core + wasm-backed participant-subset `ScpClient` + opt-in `WebCryptoCustody` / `IndexedDbStorage` adapters. Includes ESM + CJS bundles, type declarations, and the `scp-client-wasm` wasm module bundled in (no `node:` specifiers — bundle isolation is a CI invariant). Each package bundles its own copy of the shared core; there is no third `-core` package.
