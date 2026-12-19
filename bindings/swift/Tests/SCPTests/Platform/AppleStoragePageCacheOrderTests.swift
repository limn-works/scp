// Tests that `AppleStorage.open(at:encryptionKey:cipherVersion:)` makes SCP's
// page-cache configuration call before its own `sqlite3_open`.
//
// `AppleStorage` and SCP's Rust stores share the SQLCipher copy that
// `ScpFFI.xcframework` links statically. Every Rust store open refuses unless
// the process's one `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0, 0)` call
// ran before SQLite started (§17.6 of the persistence spec, SQLCipher
// configuration). An `AppleStorage.open` that skipped the call and opened first
// would start SQLite, and every Rust store open after it in the process would
// refuse.
//
// Inside one test process, whichever test first starts SQLite decides that
// outcome for the whole run, so a test in the shared process would fail or pass
// by test order. The case below runs its body in a child process of its own
// (a Swift Testing exit test): in that fresh process `AppleStorage.open` is the
// first code to touch SQLite, and the Rust store open that follows succeeds
// only when `AppleStorage.open` made the configuration call before
// `sqlite3_open`.

#if os(macOS)

    import Foundation
    @testable import SCP
    import Testing

    /// Opens an `AppleStorage`, the first SQLite use in the calling process,
    /// and then a Rust `SqliteStorage` through `SCP.withStorage(sqliteDir:key:)`,
    /// which refuses unless the page-cache configuration call ran before SQLite
    /// started.
    private func openAppleStorageThenRustStore() async throws {
        let manager = FileManager.default
        let dir = manager.temporaryDirectory
            .appendingPathComponent("scp-page-cache-order-\(UUID().uuidString)", isDirectory: true)
        let rustDir = dir.appendingPathComponent("rust", isDirectory: true)
        try manager.createDirectory(at: rustDir, withIntermediateDirectories: true)
        defer { try? manager.removeItem(at: dir) }

        _ = try AppleStorage.open(
            at: dir.appendingPathComponent("apple.db"),
            encryptionKey: Data(repeating: 0x2A, count: 32)
        )
        let scp = try SCP.withStorage(sqliteDir: rustDir, key: Data(repeating: 0x42, count: 32))
        try await scp.shutdown(timeout: 1)
    }

    @Suite("AppleStorage page-cache configuration order")
    struct AppleStoragePageCacheOrderTests {
        @Test("A Rust store opens after AppleStorage started SQLite in a fresh process")
        func rustStoreOpensAfterAppleStorageOpenedFirst() async throws {
            // The child exits 0 whether or not the open succeeds and reports
            // the outcome on its standard output, so the refusal's text reaches
            // the assertion below; a crash fails the exit status instead.
            let result = try #require(
                await #expect(processExitsWith: .success, observing: [\.standardOutputContent]) {
                    let outcome: String
                    do {
                        try await openAppleStorageThenRustStore()
                        outcome = "opened"
                    } catch {
                        outcome = "refused: \(error)"
                    }
                    FileHandle.standardOutput.write(Data(outcome.utf8))
                }
            )
            let outcome = String(bytes: result.standardOutputContent, encoding: .utf8)
            #expect(outcome == "opened")
        }
    }

#endif
