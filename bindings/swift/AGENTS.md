# Swift SDK (`bindings/swift/`)

Every public method calls exactly one UniFFI bridge function, and no protocol logic lives in Swift (ADR-026, the Swift SDK, in `.docs/adrs/phase-5.md`). Follow `.docs/standards/swift.md`.

## The generated bindings

- `Sources/SCP/Internal/ScpBindings.swift` is UniFFI output. Do not edit it; it runs to thousands of lines, so grep it instead of reading it whole.
- The Swift SDK ships through a separate SPM mirror that the release pipeline publishes, and CI's Swift jobs regenerate `ScpBindings.swift` from the current Rust source (`build-xcframework.sh --dev`) before compiling. The `swift` column of the SDK capability matrix is checked against the Rust UniFFI surface, not against this file.
- The committed file is the bridge's shipped surface: byte for byte what `uniffi-bindgen` generates from `scp-ffi-uniffi` built with its default features, as `build-xcframework.sh` builds it without `--dev`. UniFFI computes each `uniffi_scp_ffi_uniffi_checksum_*` constant over an item's FFI signature and doc comment, and one mismatch makes the whole SDK `fatalError` at first use. Job `rust-build-uniffi-production` in `.github/workflows/ci.yml` regenerates the file and fails on any difference (`scripts/check-swift-bindings-fresh.py`), so a change to the bridge commits the regenerated file with it. Never hand-edit it, and never commit the copy `build-xcframework.sh --dev` writes: `--dev` builds the `testing` feature, which exports `TestingCallbackCustody` and the `testing_*` functions that a shipped library lacks. Regenerate with:
  `cargo build -p scp-ffi-uniffi && target/debug/uniffi-bindgen generate --library target/debug/libscp_ffi_uniffi.dylib --language swift --out-dir <dir>`, then copy `<dir>/scp.swift` over `ScpBindings.swift`. Under a `CARGO_TARGET_DIR` or a `build.target-dir`, read both paths under that directory.
- Swift exposes a Rust field name as the argument label. `ScpError.Validation` comes from a Rust variant whose field is `msg`, so write `ScpError.Validation(msg: "…", code: "SCP-XXX-NNNN")`, not `message:`. Read the literal labels in `ScpBindings.swift` for any generated case.
- Without the XCFramework, `swift build` skips the target that "does not contain a binary artifact", so it type-checks less than CI does; a wrong label compiles locally and fails the macOS `Swift / build + test` job.

## Writing Swift here

- **Never write `@unchecked Sendable`.** Alec: "not cool. we don't like those." When strict concurrency flags a type, drop the `Sendable` conformance if the type never crosses an actor boundary; otherwise change its fields to `Sendable` types.
- Use actors, not locks. The target is macOS 14 and iOS 17, which lack `Synchronization.Mutex`.
- UniFFI async functions are already `async throws`; call them with `try await`, never through `withCheckedThrowingContinuation`.

