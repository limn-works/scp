# TypeScript SDK (`bindings/typescript/`)

Use bun, never npm or npx. Follow `.docs/standards/typescript.md`. Biome handles lint and format; `bun run check` runs `tsc --noEmit`.

## Values crossing the napi-rs bridge

- A napi-rs callback whose argument is a tuple, such as `ThreadsafeFunction<(String, Vec<u8>), …>`, receives one argument: a two-element array. Write the JavaScript side as `sign: ([keyId, message]) => …`. A single-value callback receives one positional argument. The `#[napi(ts_type = "(keyId, message) => ...")]` annotation implies positional arguments and is wrong; trust the runtime.
- A napi `Vec<u8>` parameter or return value is a JavaScript `Array<number>`, not a `Uint8Array`; passing a `Uint8Array` throws "Given napi value is not an array". Accept `Uint8Array | readonly number[]`, convert inputs with `ArrayBuffer.isView(x) ? Array.from(x) : x`, and wrap byte returns in `Uint8Array.from(raw)`, as `broadcastPublish` does.

## Testing against the real addon

Run locally only the test files you are writing or changing, and let CI's `typescript-check` job run the whole `bun test` suite. The real-napi tests skip themselves when no built `.node` exists, and some failures appear only when every test file runs in one process. To run a real-napi test file you wrote or changed, first build the addon (`cargo build -p scp-ffi-napi --profile ci-bridge --features scp-ffi-napi/testing`, then copy `target/ci-bridge/libscp_ffi_napi.dylib` (`.so` on Linux) to `node_modules/@limn-works/scp-ts-napi-<platform>/index.node` with a one-line `package.json`), then run `bun test tests/<file>.test.ts`. `ci-bridge` is the profile CI's napi-addon job builds the tests' addon with, and it compiles incrementally. On a 16-core Mac, a cold build took 730 s, and a rebuild after a one-line scp-runtime edit took 72-79 s, against 1,331 s and 745 s under `--release`. Start the cold build in the background.

## Code that also runs in a browser

`Buffer`, `process`, and `setImmediate` do not exist in browsers or edge runtimes, and referencing one throws `ReferenceError`. `tsc` stays silent because `@types/node` declares them, and every test under Node or Bun passes. Once, a JWT decoder in `src/trust.ts` (since deleted) called `Buffer.from(…, "base64url")` inside a `try`/`catch` that returned `null`, so in a browser every token decoded to `null` and `evaluateLayer1` reported all-false: a verdict that looks legitimate.

- On any path more than one runtime runs, treat Node globals as absent. Feature-detect with `typeof X !== "undefined"` and fall back to Web APIs: `atob`/`btoa`, `TextEncoder`/`TextDecoder`, `crypto.subtle`, `queueMicrotask`.
- Never let a `try`/`catch` turn a `ReferenceError` into a fail-closed value. A missing global is a packaging defect, not a data outcome.
- Test each fallback by deleting the global (`delete globalThis.Buffer`, restored in a `finally`) and calling the code; without such a test the fallback is dead code.
- Browser `atob` accepts standard base64, not base64url: map `-`→`+` and `_`→`/` and re-pad first.
- The rules bind every file more than one runtime compiles. That includes `src/errors.ts`, which the browser package `bindings/typescript-wasm/` bundles through the `@scp-core/errors` path alias, so a Node global there breaks `mapBridgeError` for every browser error.
