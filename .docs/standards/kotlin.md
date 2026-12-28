# Kotlin Standards

Kotlin conventions, toolchain, and CI for the SCP Kotlin SDK. References `sdk-common.md` for cross-language invariants and `conventions.md` for git/branch conventions. See `.docs/scaffold/kotlin.md` for the build blueprint (package layout, UniFFI bridge, build config, type definitions).

## Toolchain

| Tool | Version | Purpose |
|------|---------|---------|
| Kotlin | 2.5 | Language version |
| JVM | 17+ | Minimum target of the published classes (Android API 26+, server-side); JDK 21 builds and tests them, because detekt 1.23.8 does not run on JDK 25 |
| Gradle | 9.x (Kotlin DSL) | Build system |
| UniFFI | latest | FFI bridge from Rust (shared UDL with Swift) |
| kotlinx.coroutines | latest | Async/coroutine support |
| ktlint | 1.8.0 | Linter (Kotlin style guide enforcement) |
| detekt | 1.23.8 | Static analysis (complexity, code smells) |
| JUnit 6 | latest | Test framework |
| kotlinx.coroutines.test | latest | Coroutine test support |

### Native libraries and OpenSSL

Each `.so` file an Android AAR carries (`scp-ffi-uniffi`) embeds an OpenSSL compiled from source (`scp-ffi-uniffi/vendored-openssl`) that SQLCipher uses, because Android ships no OpenSSL an app may link. A `.so` loads no `libcrypto` or `libssl` and exports no OpenSSL symbol. `sdk-common.md` §OpenSSL in Prebuilt Client Artifacts states that rule for every client artifact, and its reason and cost.

## Code Style

### Coroutine-first

All I/O operations are `suspend` functions. Streaming uses `Flow<T>`. Blocking FFI calls are wrapped in `withContext(Dispatchers.IO)` to keep callers off the main thread.

A call to a UniFFI-generated `suspend fun` also runs on an injected I/O dispatcher that dispatches, never on the caller's dispatcher. UniFFI resumes the Kotlin continuation from the Rust thread that woke the future while that thread holds the future's scheduler mutex, so a continuation that resumes inline there (a caller on `Dispatchers.Unconfined`) polls the future again, relocks the mutex, and never returns. The SDK routes every such call through one function that switches to the I/O dispatcher and refuses one that runs its tasks inline with `IllegalStateException` before the call starts.

### Naming

- Types/classes: `PascalCase`
- Functions/methods/properties: `camelCase`
- Constants: `SCREAMING_SNAKE_CASE`
- Packages: `lowercase` (`works.limn.scp`)
- Files: `PascalCase.kt`

## Testing

### JUnit 5

```kotlin
class IdentityTest {
    @Test
    fun `create identity returns a 32-byte identifier`() = runTest {
        val identity = scp.identityCreateInMemory() // test-harness helper, spec 03 §3.2.2
        // 09-security-model.md §9.7.4.2 R13
        assertEquals(32, identity.identifier.size)
    }

    @Test
    fun `context send requires active state`() = runTest {
        // ...
    }

    @Test
    fun `ucan rejects replayed nonce`() = runTest {
        // ...
    }
}
```

### Coroutine test support

Use `kotlinx.coroutines.test.runTest` for all suspend function tests.

### Test naming

Use backtick-quoted descriptive names: `` `action condition or expected result` ``.

## Lint Configuration

### ktlint

Enforces the official Kotlin coding conventions. No custom rules — use defaults.

### detekt

`detekt.yml`:

```yaml
complexity:
  CyclomaticComplexMethod:
    threshold: 25
  LongMethod:
    threshold: 60
  TooManyFunctions:
    thresholdInFiles: 30

style:
  ForbiddenComment:
    values: ["TODO", "FIXME", "HACK"]
  MaxLineLength:
    maxLineLength: 120
```

## CI Commands

```bash
# Format check
./gradlew ktlintCheck

# Lint
./gradlew detekt

# Build (`build` runs the tests, so it takes the same opt-in as `test`)
./gradlew build -Pscp.uniffi.cargoFeatures=testing

# Test (the tests load a cdylib built with the `testing` feature)
./gradlew test -Pscp.uniffi.cargoFeatures=testing

# Publish to Maven Local
./gradlew publishToMavenLocal

# Publish to Maven Central (release)
./gradlew publish
```

## CI Matrix

`.github/workflows/ci.yml` and `.github/workflows/build-matrix.yml` are the record of which jobs run for this SDK, on which runners, and on which trigger. Read the workflow before you state that a check exists: this file lists no jobs, so that no table here can name a job the workflows do not contain.
