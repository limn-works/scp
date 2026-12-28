@testable import SCP
import XCTest

/// Reads `tests/conformance/vectors/outlet_error_fixtures.json`, the
/// cross-SDK fixture file that the Rust test
/// `crates/scp-testing/tests/integration/outlet_error_conformance.rs` reads
/// too, for the three outlet error test classes in this file.
protocol OutletErrorFixtureReading {}

/// A fixture file entry that lacks the structure these tests read.
struct FixtureFormatError: Error {
    let reason: String
}

/// The three fixture arrays of the fixture file.
struct FixtureFile {
    let fixtures: [JSONValue]
    let malformed: [JSONValue]
    let supplementary: [JSONValue]
}

extension OutletErrorFixtureReading {
    /// The repository root, five levels above this file
    /// (`bindings/swift/Tests/SCPTests/…`).
    static var repoRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // SCPTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // swift
            .deletingLastPathComponent() // bindings
            .deletingLastPathComponent() // repository root
    }

    func loadFixtures() throws -> FixtureFile {
        let url = Self.repoRoot.appendingPathComponent("tests/conformance/vectors/outlet_error_fixtures.json")
        let root = try JSONDecoder().decode([String: JSONValue].self, from: Data(contentsOf: url))
        func array(_ key: String) throws -> [JSONValue] {
            guard case let .array(entries)? = root[key], !entries.isEmpty else {
                throw FixtureFormatError(reason: "fixture file has no non-empty \(key) array")
            }
            return entries
        }
        return try FixtureFile(fixtures: array("fixtures"), malformed: array("malformed"), supplementary: array("supplementary"))
    }

    /// `entry` without the fixture-file marker keys.
    func withoutMarkers(_ entry: JSONValue) throws -> JSONValue {
        guard case var .object(fields) = entry else {
            throw FixtureFormatError(reason: "fixture entry is not an object")
        }
        fields["name"] = nil
        fields["malformed"] = nil
        fields["supplementary"] = nil
        return .object(fields)
    }

    func string(_ entry: JSONValue, _ key: String) throws -> String {
        guard case let .string(value)? = entry[key] else {
            throw FixtureFormatError(reason: "fixture entry has no string \(key)")
        }
        return value
    }

    /// The class of the ``OutletError`` case `error` is. The switch is
    /// exhaustive, so a ninth case, or a missing one, fails to compile.
    func caseClass(_ error: OutletError) -> OutletErrorClass {
        switch error {
        case .outletProtocolError:
            return .protocol
        case .outletAuthorizationError:
            return .authorization
        case .outletInputError:
            return .input
        case .outletExecutionError:
            return .execution
        case .outletOutputError:
            return .output
        case .outletEconomicError:
            return .economic
        case .outletTransportError:
            return .transport
        case .outletGovernanceError:
            return .governance
        }
    }
}

/// Story SCP-OUT-031 bridge-mapper tests for the Swift outlet error taxonomy (spec 05
/// §5.4.4, "Outlet Error Taxonomy").
///
/// The tests read the cross-SDK fixture file
/// `tests/conformance/vectors/outlet_error_fixtures.json`, which the Rust test
/// `crates/scp-testing/tests/integration/outlet_error_conformance.rs` reads
/// too. They cover the bridge-error mapper, the descriptor round trip of every
/// `fixtures` and `supplementary` entry, the refusal of every `malformed`
/// entry, the message redactor, ``Credit``'s `invalidGrant` refusal, and
/// ``CatalogKey``.
///
/// `InvocationHandle.grantCredit(_:)` takes a ``Credit``, so passing a raw
/// integer to it fails to compile; no runtime test can express that refusal.
final class OutletErrorConformanceTests: XCTestCase, OutletErrorFixtureReading {
    // MARK: - Bridge error to class

    /// Every fixture's `(code, class, slug)`, rendered as the bridges render
    /// `ContextError::Outlet`, maps to the case of the fixture's class with the
    /// code and slug the message names. The bridge message carries no retry
    /// policy and no detail, so both are absent.
    func testFromBridgeBuildsTheCaseOfTheCodesClassForEveryFixture() throws {
        for entry in try loadFixtures().fixtures {
            let code = try string(entry, "code")
            let slug = try string(entry, "slug")
            let wireClass = try string(entry, "class")
            let message = "[\(code)] \(wireClass): \(slug)"
            let mapped = try XCTUnwrap(
                OutletError.fromBridge(ScpError.Outlet(msg: message, code: code)),
                message
            )
            XCTAssertEqual(caseClass(mapped).rawValue, wireClass, message)
            XCTAssertEqual(mapped.class.rawValue, wireClass, message)
            XCTAssertEqual(mapped.code, code, message)
            XCTAssertEqual(mapped.slug, slug, message)
            XCTAssertNil(mapped.retry, message)
            XCTAssertNil(mapped.detail, message)
            XCTAssertEqual(mapped.sourceChain, [], message)
        }
    }

    /// The first and last code of each class's ten-code range map to that
    /// class.
    func testFromBridgeUsesTheTenCodeRangeOfEachClass() throws {
        for (index, errorClass) in OutletErrorClass.allCases.enumerated() {
            for number in [6100 + 10 * index, 6109 + 10 * index] {
                let code = "SCP-OUTLET-\(number)"
                let mapped = try XCTUnwrap(
                    OutletError.fromBridge(ScpError.Outlet(msg: "[\(code)] \(errorClass.rawValue): x.y", code: code)),
                    code
                )
                XCTAssertEqual(caseClass(mapped), errorClass, code)
                XCTAssertEqual(mapped.code, code)
                XCTAssertEqual(mapped.slug, "x.y")
            }
        }
    }

    /// The mapper keeps the original error (returns nil) for a code outside
    /// 6100..6179, for a non-outlet error, and for a message that does not
    /// name the code's class and a valid slug.
    func testFromBridgeKeepsEveryOtherErrorUnchanged() {
        let kept: [ScpError] = [
            .Outlet(msg: "[SCP-OUTLET-6099] protocol: protocol.violation", code: "SCP-OUTLET-6099"),
            .Outlet(msg: "[SCP-OUTLET-6180] governance: governance.x", code: "SCP-OUTLET-6180"),
            .Outlet(msg: "outlet not found", code: "SCP-OUTLET-6002"),
            .Context(msg: "[SCP-OUTLET-6110] authorization: authorization.denied", code: "SCP-OUTLET-6110"),
            .Outlet(msg: "[SCP-OUTLET-6110] protocol: authorization.denied", code: "SCP-OUTLET-6110"),
            .Outlet(msg: "[SCP-OUTLET-6111] authorization: authorization.denied", code: "SCP-OUTLET-6110"),
            .Outlet(msg: "[SCP-OUTLET-6110] authorization: Not A Slug", code: "SCP-OUTLET-6110"),
            .Outlet(msg: "[SCP-OUTLET-6110] authorization: ", code: "SCP-OUTLET-6110"),
            .Outlet(msg: "[SCP-OUTLET-x6110] authorization: authorization.denied", code: "SCP-OUTLET-x6110")
        ]
        for error in kept {
            XCTAssertNil(OutletError.fromBridge(error), "\(error)")
        }
    }

    /// `translatingOutletErrors` rethrows a taxonomy bridge error as the
    /// ``OutletError`` and every other error as itself.
    func testTranslatingOutletErrorsRethrowsOnlyTaxonomyErrors() async throws {
        do {
            _ = try await translatingOutletErrors { () async throws -> String in
                throw ScpError.Outlet(msg: "[SCP-OUTLET-6150] economic: economic.escrow-overflow", code: "SCP-OUTLET-6150")
            }
            XCTFail("the closure threw")
        } catch let OutletError.outletEconomicError(info) {
            XCTAssertEqual(info.code, "SCP-OUTLET-6150")
            XCTAssertEqual(info.slug, "economic.escrow-overflow")
        }
        do {
            _ = try await translatingOutletErrors { () async throws -> String in
                throw ScpError.Outlet(msg: "outlet deregistration refused", code: "SCP-OUTLET-6036")
            }
            XCTFail("the closure threw")
        } catch let ScpError.Outlet(msg, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6036")
            XCTAssertEqual(msg, "outlet deregistration refused")
        }
        do {
            _ = try await translatingOutletErrors { () async throws -> String in
                throw ScpError.Permission(msg: "[SCP-PERM-3001] not the invoker", code: "SCP-PERM-3001")
            }
            XCTFail("the closure threw")
        } catch let ScpError.Permission(_, code) {
            XCTAssertEqual(code, "SCP-PERM-3001")
        }
    }

    /// The production ``ContextOutletBridge`` and ``ContextStreamBridge`` run
    /// the mapper: a UniFFI `Scp` that refuses with `SCP-OUTLET-6110` reaches
    /// the caller as ``OutletError/outletAuthorizationError(_:)``.
    func testProductionBridgesThrowTheOutletErrorForABridgeRefusal() async throws {
        let refusal = ScpError.Outlet(msg: "[SCP-OUTLET-6110] authorization: authorization.denied", code: "SCP-OUTLET-6110")
        let native = RefusingOutletScp(noPointer: Scp.NoPointer())
        native.refusal = refusal
        let scp = SCP(inner: native)
        let context = Context(
            scp: scp,
            handle: ContextHandle(noPointer: ContextHandle.NoPointer()),
            identity: Identity(noPointer: Identity.NoPointer()),
            contextId: "ctx-source",
            creatorDid: "did:dht:creator",
            initialState: .active
        )
        do {
            _ = try await ContextOutletBridge(context: context).get(outletId: "summarizer")
            XCTFail("the bridge refused")
        } catch let OutletError.outletAuthorizationError(info) {
            XCTAssertEqual(info.code, "SCP-OUTLET-6110")
            XCTAssertEqual(info.slug, "authorization.denied")
        }
        let streamBridge = ContextStreamBridge(scp: scp, handle: ContextHandle(noPointer: ContextHandle.NoPointer()))
        do {
            _ = try await streamBridge.pollNext(handleId: "stream-1")
            XCTFail("the bridge refused")
        } catch let OutletError.outletAuthorizationError(info) {
            XCTAssertEqual(info.code, "SCP-OUTLET-6110")
            XCTAssertEqual(info.slug, "authorization.denied")
        }
        XCTAssertEqual(native.calls, ["outletGet:summarizer", "outletStreamPollNext:stream-1"])
    }
}

/// Descriptor reader and writer tests (story SCP-OUT-031).
final class OutletErrorDescriptorTests: XCTestCase, OutletErrorFixtureReading {
    // MARK: - Descriptor round trip

    /// Every `fixtures` and `supplementary` entry builds the case of its class,
    /// and writing it back yields the entry without its marker keys.
    func testEveryFixtureAndSupplementaryEntryRoundTripsFieldForField() throws {
        let file = try loadFixtures()
        XCTAssertGreaterThanOrEqual(file.fixtures.count, 30)
        for entry in file.fixtures + file.supplementary {
            let name = try string(entry, "name")
            let error = try OutletError.fromDescriptor(entry)
            XCTAssertEqual(caseClass(error).rawValue, try string(entry, "class"), name)
            XCTAssertEqual(error.code, try string(entry, "code"), name)
            XCTAssertEqual(error.slug, try string(entry, "slug"), name)
            XCTAssertEqual(error.descriptor(), try withoutMarkers(entry), name)
        }
    }

    /// The supplementary entries keep the 32-byte panic hash and a `u64`
    /// elapsed time above 2^53 exactly.
    func testSupplementaryEntriesKeepExactFieldValues() throws {
        let file = try loadFixtures()
        var details: [String: OutletErrorDetail] = [:]
        for entry in file.supplementary {
            try details[string(entry, "name")] = try OutletError.fromDescriptor(entry).detail
        }
        XCTAssertEqual(details["supp--execution-panic-hash-bytes"], .executionPanic(panicLocationHash: Array(UInt8(0) ... 31)))
        XCTAssertEqual(details["supp--execution-timeout-large-u64"], .executionTimeout(elapsedMs: 9_007_199_254_740_993))
    }

    /// The descriptor reader keeps `pad_nonce`, `registration_event_id`, a
    /// backoff retry and a source chain, and the writer emits them back.
    func testDescriptorKeepsEnvelopeFieldsAndSourceChain() throws {
        let descriptor: JSONValue = [
            "code": "SCP-OUTLET-6160",
            "slug": "transport.relay-unavailable",
            "class": "transport",
            "message": "relay unavailable",
            "retry": ["policy": "with-backoff", "min": ["secs": 1, "nanos": 0], "max": ["secs": 30, "nanos": 5]],
            "detail": ["shape": "transport-relay", "relay_url_kind": "ws-loopback"],
            "source_chain": [
                ["context_id": "ctx-outer", "hop_index": 0, "wrapped_code": "SCP-OUTLET-6160"],
                ["context_id": "ctx-inner", "hop_index": 1, "wrapped_code": "SCP-OUTLET-6160"]
            ],
            "pad_nonce": "000102030405060708090a0b0c0d0e0f",
            "registration_event_id": "ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00"
        ]
        let error = try OutletError.fromDescriptor(descriptor)
        guard case let .outletTransportError(info) = error else {
            return XCTFail("expected outletTransportError, got \(error)")
        }
        XCTAssertEqual(info.retry, try .withBackoff(min: RetryDelay(secs: 1, nanos: 0), max: RetryDelay(secs: 30, nanos: 5)))
        XCTAssertEqual(info.detail, .transportRelay(relayUrlKind: .wsLoopback))
        XCTAssertEqual(info.sourceChain, [
            ContextHop(contextId: "ctx-outer", hopIndex: 0, wrappedCode: "SCP-OUTLET-6160"),
            ContextHop(contextId: "ctx-inner", hopIndex: 1, wrappedCode: "SCP-OUTLET-6160")
        ])
        XCTAssertEqual(info.padNonce, Array(UInt8(0) ... 15))
        XCTAssertEqual(error.descriptor(), descriptor)
    }

    // MARK: - Descriptor refusals

    /// One change per refused field, each paired with the field the refusal
    /// must name.
    static func malformedFieldCases() -> [(field: String, change: (inout [String: JSONValue]) -> Void)] {
        [
            ("code", { $0 = [:] }),
            ("code", { $0["code"] = nil }),
            ("code", { $0["code"] = "SCP-OUTLET-6180" }),
            ("code", { $0["code"] = "SCP-CTX-2001" }),
            ("class", { $0["class"] = "billing" }),
            ("slug", { $0["slug"] = "Execution.Timeout" }),
            ("message", { $0["message"] = 7 }),
            ("message", { $0["message"] = .string(String(repeating: "m", count: 1025)) }),
            ("retry", { $0["retry"] = nil }),
            ("retry.policy", { $0["retry"] = ["policy": "sometimes"] }),
            ("retry.delay", { $0["retry"] = ["policy": "after"] }),
            ("retry.delay.nanos", { $0["retry"] = ["policy": "after", "delay": ["secs": 1, "nanos": 1_000_000_000]] }),
            ("retry.min", { $0["retry"] = ["policy": "with-backoff", "min": ["secs": 9, "nanos": 0], "max": ["secs": 1, "nanos": 0]] }),
            ("retry.extra", { $0["retry"] = ["policy": "never", "extra": true] }),
            ("detail.elapsed_ms", { $0["detail"] = ["shape": "execution-timeout", "elapsed_ms": -1] }),
            ("detail.elapsed_ms", { $0["detail"] = ["shape": "execution-timeout"] }),
            ("detail.note", { $0["detail"] = ["shape": "execution-timeout", "elapsed_ms": 5, "note": "x"] }),
            ("detail.shape", { $0["detail"] = ["shape": "free-form"] }),
            ("detail.panic_location_hash", { $0["detail"] = ["shape": "execution-panic", "panic_location_hash": [1, 2, 3]] }),
            ("pad_nonce", { $0["pad_nonce"] = "00" }),
            ("pad_nonce", { $0["pad_nonce"] = "0000000000000000000000000000000G" }),
            ("pad_nonce", { $0["pad_nonce"] = "000000000000000000000000000000AA" }),
            ("registration_event_id", { $0["registration_event_id"] = 0 }),
            ("source_chain", { $0["source_chain"] = "ctx" }),
            ("source_chain[0].hop_index", {
                $0["source_chain"] = [["context_id": "c", "hop_index": 70000, "wrapped_code": "SCP-OUTLET-6130"]]
            }),
            ("source_chain[0].wrapped_code", {
                $0["source_chain"] = [["context_id": "c", "hop_index": 0, "wrapped_code": "denied"]]
            }),
            ("source_chain", {
                let hop: JSONValue = ["context_id": "c", "hop_index": 0, "wrapped_code": "SCP-OUTLET-6130"]
                $0["source_chain"] = .array(Array(repeating: hop, count: 17))
            }),
            ("surprise", { $0["surprise"] = true })
        ]
    }

    /// Every `malformed` entry is refused as a detail shape its class does not
    /// allow, and the eight entries cover all eight classes.
    func testEveryMalformedEntryIsRefusedAsADetailShapeMismatch() throws {
        var covered = Set<OutletErrorClass>()
        for entry in try loadFixtures().malformed {
            let name = try string(entry, "name")
            let errorClass = try XCTUnwrap(OutletErrorClass(rawValue: string(entry, "class")), name)
            guard case let .string(shape)? = entry["detail"]?["shape"] else {
                return XCTFail("\(name) has no detail.shape")
            }
            XCTAssertThrowsError(try OutletError.fromDescriptor(entry), name) { error in
                XCTAssertEqual(
                    error as? OutletErrorDescriptorError,
                    .detailShapeMismatch(class: errorClass, shape: shape),
                    name
                )
            }
            covered.insert(errorClass)
        }
        XCTAssertEqual(covered, Set(OutletErrorClass.allCases))
    }

    /// A descriptor whose `class` does not own its `code`'s range is refused.
    func testADescriptorWhoseClassDoesNotOwnItsCodeIsRefused() throws {
        let entry = try XCTUnwrap(loadFixtures().fixtures.first { (try? string($0, "code")) == "SCP-OUTLET-6110" })
        guard case var .object(fields) = entry else {
            return XCTFail("fixture entry is not an object")
        }
        fields["class"] = "input"
        fields["detail"] = ["shape": "field-violation", "field_path": "/x", "violation": "type"]
        XCTAssertThrowsError(try OutletError.fromDescriptor(.object(fields))) { error in
            XCTAssertEqual(error as? OutletErrorDescriptorError, .classDoesNotOwnCode(class: .input, code: "SCP-OUTLET-6110"))
        }
    }

    /// Each absent, unknown, mistyped or out-of-domain field is refused with
    /// ``OutletErrorDescriptorError/malformedField(field:reason:)`` naming it.
    func testMalformedFieldsAreRefusedByName() throws {
        let valid: [String: JSONValue] = [
            "code": "SCP-OUTLET-6130",
            "slug": "execution.timeout",
            "class": "execution",
            "message": "timed out",
            "retry": ["policy": "never"],
            "detail": ["shape": "execution-timeout", "elapsed_ms": 5]
        ]
        XCTAssertNoThrow(try OutletError.fromDescriptor(.object(valid)))
        for (field, change) in Self.malformedFieldCases() {
            var fields = valid
            change(&fields)
            XCTAssertThrowsError(try OutletError.fromDescriptor(.object(fields)), field) { error in
                guard case let .malformedField(refused, _)? = error as? OutletErrorDescriptorError else {
                    return XCTFail("\(field): expected malformedField, got \(error)")
                }
                XCTAssertEqual(refused, field)
            }
        }
        XCTAssertThrowsError(try OutletError.fromDescriptor("not an object")) { error in
            guard case let .malformedField(refused, _)? = error as? OutletErrorDescriptorError else {
                return XCTFail("expected malformedField, got \(error)")
            }
            XCTAssertEqual(refused, "descriptor")
        }
    }
}

/// Redaction, invalid-grant and catalog-key tests (story SCP-OUT-031).
final class OutletErrorRedactionAndKeyTests: XCTestCase, OutletErrorFixtureReading {
    // MARK: - PII redaction

    /// The fixture message carrying an email address and a `did:key:`
    /// identifier prints redacted in every developer-facing form, while the
    /// descriptor keeps it verbatim for the round trip.
    func testTheDeveloperFacingMessageRedactsEmailAndDid() throws {
        let entry = try XCTUnwrap(loadFixtures().fixtures.first { (try? string($0, "slug")) == "authorization.denied" })
        let raw = try string(entry, "message")
        XCTAssertTrue(raw.contains("alice@example.com"))
        XCTAssertTrue(raw.contains("did:key:"))
        let error = try OutletError.fromDescriptor(entry)
        XCTAssertEqual(error.message, "Access denied for [redacted] acting as [redacted] on this outlet.")
        let printed = [
            error.message,
            error.info.message,
            String(describing: error),
            String(reflecting: error),
            error.localizedDescription,
            "\(error.info)",
            String(reflecting: error.info)
        ]
        for form in printed {
            XCTAssertFalse(form.contains("alice@example.com"), form)
            XCTAssertFalse(form.contains("did:key:"), form)
            XCTAssertFalse(form.contains("z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"), form)
        }
        XCTAssertEqual(error.descriptor()["message"], .string(raw))
    }

    func testRedactReplacesEveryEmailAndEveryDid() {
        XCTAssertEqual(
            OutletError.redact("mail bob.o'neil+tag@mail.example.org and a_b%c@x.io now"),
            "mail bob.o'[redacted] and [redacted] now"
        )
        XCTAssertEqual(
            OutletError.redact("did:web:example.com:user:alice and did:dht:abc123 joined"),
            "[redacted] and [redacted] joined"
        )
        XCTAssertEqual(OutletError.redact("no identifiers here"), "no identifiers here")
        XCTAssertEqual(OutletError.redact("did:Key:abc is not a DID method"), "did:Key:abc is not a DID method")
    }

    // MARK: - InvalidGrant

    /// `Credit(0)` throws the Input-class `invalidGrant` case with code
    /// `SCP-OUTLET-6120` and slug `input.invalid-grant`, and the thrown value is
    /// an ``OutletError``.
    func testCreditZeroThrowsInvalidGrantUnderTheInputClass() {
        XCTAssertThrowsError(try Credit(0)) { error in
            XCTAssertTrue(error is OutletError)
            guard case let OutletError.outletInputError(.invalidGrant(info)) = error else {
                return XCTFail("expected OutletInputFailure.invalidGrant, got \(error)")
            }
            XCTAssertEqual(info.code, "SCP-OUTLET-6120")
            XCTAssertEqual(info.slug, "input.invalid-grant")
            XCTAssertEqual(info.class, .input)
            XCTAssertEqual(info.retry, .never)
            XCTAssertEqual(info.detail, .fieldViolation(fieldPath: "/grant", violation: "range"))
        }
    }

    /// A descriptor or a bridge error carrying slug `input.invalid-grant` builds
    /// the same `invalidGrant` case.
    func testInvalidGrantSlugBuildsTheInvalidGrantCaseFromEverySource() throws {
        let entry = try XCTUnwrap(loadFixtures().fixtures.first { (try? string($0, "slug")) == "input.invalid-grant" })
        guard case OutletError.outletInputError(.invalidGrant) = try OutletError.fromDescriptor(entry) else {
            return XCTFail("the input.invalid-grant fixture must build invalidGrant")
        }
        let bridged = OutletError.fromBridge(
            ScpError.Outlet(msg: "[SCP-OUTLET-6120] input: input.invalid-grant", code: "SCP-OUTLET-6120")
        )
        guard case .outletInputError(.invalidGrant)? = bridged else {
            return XCTFail("the bridge error must build invalidGrant, got \(String(describing: bridged))")
        }
        let violation = OutletError.fromBridge(
            ScpError.Outlet(msg: "[SCP-OUTLET-6120] input: input.schema-violation", code: "SCP-OUTLET-6120")
        )
        guard case .outletInputError(.violation)? = violation else {
            return XCTFail("input.schema-violation must build violation, got \(String(describing: violation))")
        }
    }

    // MARK: - CatalogKey

    func testCatalogKeyAcceptsWhatRustCatalogKeyTryNewAccepts() throws {
        let segment = String(repeating: "a", count: 64)
        let longest = [segment, segment, segment, String(repeating: "b", count: 61)].joined(separator: ".")
        XCTAssertEqual(longest.utf8.count, CatalogKey.maxBytes)
        for key in ["a", "authorization.denied", "a-1.b2", "x.y.z", segment, longest] {
            XCTAssertEqual(try CatalogKey(key).raw, key)
        }
        for entry in try loadFixtures().fixtures {
            let slug = try string(entry, "slug")
            XCTAssertEqual(try CatalogKey(slug).raw, slug)
        }
    }

    func testCatalogKeyRefusesEveryOtherString() {
        let segment = String(repeating: "a", count: 64)
        let tooLong = [segment, segment, segment, String(repeating: "b", count: 62)].joined(separator: ".")
        let refused = [
            "", "A", "1a", "-a", "a.", ".a", "a..b", "a_b", "a b", "a.1b", "é",
            segment + "a", tooLong
        ]
        for key in refused {
            XCTAssertThrowsError(try CatalogKey(key), key) { error in
                XCTAssertEqual(error as? CatalogKeyError, .malformed(key: key))
            }
        }
    }
}

/// A UniFFI `Scp` with no Rust pointer whose outlet calls throw `refusal`,
/// recording each call. `contextClose` is a no-op because ``Context``'s
/// `deinit` calls it, and the generated method would dereference the absent
/// pointer.
final class RefusingOutletScp: Scp {
    var refusal = ScpError.Outlet(msg: "unset", code: "SCP-OUTLET-6000")
    var calls: [String] = []

    override func contextClose(handle _: ContextHandle, identity _: Identity) async throws {}

    override func outletGet(handle _: ContextHandle, outletId: String) async throws -> String {
        calls.append("outletGet:\(outletId)")
        throw refusal
    }

    override func outletStreamPollNext(handleId: String) async throws -> Data? {
        calls.append("outletStreamPollNext:\(handleId)")
        throw refusal
    }
}
