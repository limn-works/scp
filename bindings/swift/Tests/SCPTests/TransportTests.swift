@testable import SCP
import XCTest

/// The transport wrappers against the real UniFFI bridge:
/// ``SCP/transportManagerStatus()`` and ``SCP/transportConnect(relayUrl:)``
/// (SCP-221).
final class TransportTests: XCTestCase {
    // Implicitly unwrapped because XCTest `setUp` initializes it before any
    // test method runs — the XCTest lifecycle guarantees non-nil.
    // swiftlint:disable:next implicitly_unwrapped_optional
    var scp: SCP!

    override func setUpWithError() throws {
        try super.setUpWithError()
        scp = try SCP(storage: .inMemory)
    }

    override func tearDown() async throws {
        try await scp.shutdown(timeoutMillis: 1000)
        scp = nil
        try await super.tearDown()
    }

    /// An instance with no transport attached reports the disconnected
    /// state ADR-048 section 7a fixes for every bridge: not connected, no
    /// URL, no latency.
    func testTransportManagerStatusReportsTheDisconnectedState() async throws {
        let status = try await scp.transportManagerStatus()

        XCTAssertEqual(
            status,
            TransportStatus(connected: false, relayUrl: nil, latencyMs: nil)
        )
    }

    /// The URL reaches the bridge's check before any dial: a URL whose scheme
    /// is none of `ws`, `wss`, `http` and `https` is refused with
    /// `SCP-VALID-7000`, and the instance stays disconnected.
    func testTransportConnectRefusesAUrlWithNoTransportScheme() async throws {
        do {
            _ = try await scp.transportConnect(relayUrl: "ftp://node.example/scp")
            XCTFail("a URL with no transport scheme must be refused")
        } catch let ScpError.Validation(_, code) {
            XCTAssertEqual(code, "SCP-VALID-7000")
        }

        let status = try await scp.transportManagerStatus()
        XCTAssertFalse(status.connected)
    }
}
