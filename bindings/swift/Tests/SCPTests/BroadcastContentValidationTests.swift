@testable import SCP
import XCTest

/// One case of the shared table.
private struct InputCase: Decodable {
    let input: String
    let valid: Bool
}

/// The code each field's refusal carries.
private struct InputCodes: Decodable {
    let contentPath: String
    let mimeType: String
    let deployId: String

    enum CodingKeys: String, CodingKey {
        case contentPath = "content_path"
        case mimeType = "mime_type"
        case deployId = "deploy_id"
    }
}

/// The shared table.
private struct InputTable: Decodable {
    let codes: InputCodes
    let contentPath: [InputCase]
    let mimeType: [InputCase]
    let deployId: [InputCase]

    enum CodingKeys: String, CodingKey {
        case codes
        case contentPath = "content_path"
        case mimeType = "mime_type"
        case deployId = "deploy_id"
    }
}

/// A publish input the SDK refuses, with the code it throws.
private struct RefusedPublish {
    let asset: AssetEntry
    let deployId: String?
    let code: String
}

/// The Swift SDK refuses an invalid content path, MIME type or deploy ID
/// before any bridge call (story SCP-297), with the verdict every SDK and
/// `scp-protocol`'s server-side validators give each case of
/// `tests/conformance/vectors/broadcast_content_inputs.json` (spec §18.11.9).
final class BroadcastContentValidationTests: XCTestCase {
    private let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // SCPTests
        .deletingLastPathComponent() // Tests
        .deletingLastPathComponent() // bindings/swift
        .deletingLastPathComponent() // bindings
        .deletingLastPathComponent() // repository root

    private func loadTable() throws -> InputTable {
        let url = repoRoot.appendingPathComponent("tests/conformance/vectors/broadcast_content_inputs.json")
        return try JSONDecoder().decode(InputTable.self, from: Data(contentsOf: url))
    }

    /// Runs `validate` over `cases`: a valid input passes, and an invalid one
    /// throws `ScpError.Validation` with `code` and a message naming `field`.
    private func check(
        _ cases: [InputCase],
        code: String,
        field: String,
        _ validate: (String) throws -> Void
    ) {
        XCTAssertFalse(cases.isEmpty, field)
        for testCase in cases {
            let label = "\(field) \(testCase.input.unicodeScalars.map { String(format: "U+%04X", $0.value) })"
            do {
                try validate(testCase.input)
                XCTAssertTrue(testCase.valid, "\(label): accepted an input the node refuses")
            } catch let ScpError.Validation(msg, thrownCode) {
                XCTAssertFalse(testCase.valid, "\(label): refused a valid input: \(msg)")
                XCTAssertEqual(thrownCode, code, label)
                XCTAssertTrue(msg.contains(field), "\(label): \(msg)")
            } catch {
                XCTFail("\(label): expected ScpError.Validation, got \(error)")
            }
        }
    }

    func testContentPathCasesMatchTheSharedTable() throws {
        let table = try loadTable()
        XCTAssertEqual(table.codes.contentPath, contentPathErrorCode)
        check(table.contentPath, code: contentPathErrorCode, field: "ContentPath", validateContentPath)
    }

    func testMimeTypeCasesMatchTheSharedTable() throws {
        let table = try loadTable()
        XCTAssertEqual(table.codes.mimeType, mimeTypeErrorCode)
        check(table.mimeType, code: mimeTypeErrorCode, field: "MimeType", validateMimeType)
    }

    func testDeployIdCasesMatchTheSharedTable() throws {
        let table = try loadTable()
        XCTAssertEqual(table.codes.deployId, deployIdErrorCode)
        check(table.deployId, code: deployIdErrorCode, field: "deploy_id", validateDeployId)
    }

    /// A publish with an invalid path, content type or deploy ID throws the
    /// SDK's code, not the code the bridge gives the same input, so the
    /// refusal came before the bridge call.
    func testPublishAssetRefusesInvalidInputBeforeTheBridge() async throws {
        let scp = try SCP(storage: .inMemory)
        let author = try await createInMemoryIdentity(scp)
        let ctx = try await Context.create(scp: scp, identity: author, params: makeBroadcastParams())
        let cases = [
            RefusedPublish(
                asset: AssetEntry(path: "/a/../b", contentType: "text/html", body: Data()),
                deployId: nil,
                code: contentPathErrorCode
            ),
            RefusedPublish(
                asset: AssetEntry(path: "/a", contentType: "text/html\r\nX: 1", body: Data()),
                deployId: nil,
                code: mimeTypeErrorCode
            ),
            RefusedPublish(
                asset: AssetEntry(path: "/a", contentType: "text/html", body: Data()),
                deployId: "bad id",
                code: deployIdErrorCode
            )
        ]
        for refused in cases {
            do {
                _ = try await ctx.broadcastPublishAsset(asset: refused.asset, deployId: refused.deployId)
                XCTFail("\(refused.code): the publish succeeded")
            } catch let ScpError.Validation(_, thrownCode) {
                XCTAssertEqual(thrownCode, refused.code)
            }
            do {
                _ = try await ctx.broadcastPublishAssets(assets: [refused.asset], deployId: refused.deployId)
                XCTFail("\(refused.code): the batch publish succeeded")
            } catch let ScpError.Validation(_, thrownCode) {
                XCTAssertEqual(thrownCode, refused.code)
            }
        }
        try await scp.shutdown(timeoutMillis: 1000)
    }

    /// A site projection with an invalid index path and a deploy commit or
    /// rollback with an invalid deploy ID throw the SDK's code, not the code
    /// the bridge gives an unknown context, so the refusal came before the
    /// bridge call.
    func testNodeDeployCallsRefuseInvalidInputBeforeTheBridge() async throws {
        let scp = try SCP(storage: .inMemory)
        let identity = try await createInMemoryIdentity(scp)
        let node = try await scp.nodeStart(config: NodeStartConfig(
            reach: .local,
            identity: identity,
            blobStorage: .inMemory,
            tls: .plaintext,
            dht: .disabled,
            corsOrigins: .anyOrigin,
            bindAddr: "127.0.0.1:0"
        ))
        let codes = [
            "enableSiteProjection": contentPathErrorCode,
            "commitDeploy": deployIdErrorCode,
            "rollbackDeploy": deployIdErrorCode
        ]
        let calls: [String: () async throws -> Void] = [
            "enableSiteProjection": {
                try await node.enableSiteProjection(
                    contextId: "ctx",
                    admission: "open",
                    config: SiteConfig(hostname: "site.example.com", indexPath: "/a/../index.html")
                )
            },
            "commitDeploy": { _ = try await node.commitDeploy(contextId: "ctx", deployId: "bad id") },
            "rollbackDeploy": { try await node.rollbackDeploy(contextId: "ctx", deployId: "bad id") }
        ]
        for (name, call) in calls {
            do {
                try await call()
                XCTFail("\(name): the call succeeded")
            } catch let ScpError.Validation(_, thrownCode) {
                XCTAssertEqual(thrownCode, codes[name], name)
            } catch {
                XCTFail("\(name): expected ScpError.Validation, got \(error)")
            }
        }
        node.shutdown()
        try await scp.shutdown(timeoutMillis: 1000)
    }

    private func makeBroadcastParams() -> ContextParams {
        ContextParams(
            mode: .broadcast,
            ceiling: ["messages:read"],
            ceilingPolicy: .immutable,
            governance: .singleAdmin,
            epochRetention: 8,
            outletRegistrationPolicy: OutletRegistrationPolicy(rules: []),
            memoryScope: .full,
            ttlSeconds: 3600,
            promotable: false,
            minProtocolVersion: 0,
            maxChainDepth: nil,
            maxNestingDepth: nil,
            sessionCap: nil,
            economicPolicy: nil,
            consequenceRulesJson: nil,
            allowAutomaticAccessRevocation: false,
            capabilityRequirementsJson: nil,
            pseudonymRotation: nil
        )
    }
}
