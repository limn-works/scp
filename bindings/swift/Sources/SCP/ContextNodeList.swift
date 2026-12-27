import Foundation

/// A node list: its entries and bootstrap URLs (spec 05 §5.12.3.5), the
/// genesis member `node_list` a context founded with it publishes. Both
/// lists are labelled, so they cannot change places.
///
/// ``ContextParams/init(mode:ceiling:ceilingPolicy:governance:epochRetention:outletRegistrationPolicy:memoryScope:ttlSeconds:promotable:minProtocolVersion:maxChainDepth:maxNestingDepth:sessionCap:economicPolicy:consequenceRules:allowAutomaticAccessRevocation:capabilityRequirements:pseudonymRotation:nodeList:)``
/// encodes it to `nodeListJson`. The create refuses a list that breaks a
/// rule of spec 09 §9.6.3 "The record" with `ScpError.Validation` and the
/// rule's code:
///
/// - `entries` holds 3 to 16 URLs and `bootstrap` 1 to 15 (`SCP-VALID-7160`);
/// - a URL is at most 128 bytes long (`SCP-VALID-7161`);
/// - a URL is a node URL: scheme `ws` or `wss`, a path that ends in
///   `/scp/v1`, and for `ws` a host that is an address literal
///   (`SCP-VALID-7162`);
/// - a URL is written in its canonical form (spec 09 §9.18.2), such as a
///   lowercase host and no default port (`SCP-VALID-7163`);
/// - an entry's host is no local address literal, such as `127.0.0.1`
///   (`SCP-VALID-7164`);
/// - a bootstrap URL's host is a public address literal, never a host name
///   (`SCP-VALID-7165`) and never a local address literal (`SCP-VALID-7166`);
/// - each list is in strictly ascending byte order, so no URL repeats
///   (`SCP-VALID-7167` for a repeat, `SCP-VALID-7168` for the order);
/// - no two URLs of one list name one node: equal port, equal path and one
///   host, such as `wss://8.8.8.8/scp/v1` and `ws://8.8.8.8:443/scp/v1`
///   (`SCP-VALID-7169`).
///
/// A Swift `String` holds no lone surrogate, so every list this type holds
/// encodes to the JSON the bridge reads. The UniFFI create names no
/// template, so no template fixes the list here.
///
/// A list that passes every rule:
///
/// ```swift
/// let nodeList = ContextNodeList(
///     entries: [
///         "wss://node00.example.com/scp/v1",
///         "wss://node01.example.com/scp/v1",
///         "wss://node02.example.com/scp/v1"
///     ],
///     bootstrap: ["ws://8.8.8.1/scp/v1"]
/// )
/// ```
public struct ContextNodeList: Codable, Equatable, Hashable, Sendable {
    /// The entries, 3 to 16 node URLs.
    public let entries: [String]
    /// The bootstrap URLs, 1 to 15 node URLs whose host is a public address literal.
    public let bootstrap: [String]

    /// A list of `entries` and `bootstrap`, held as written.
    public init(entries: [String], bootstrap: [String]) {
        self.entries = entries
        self.bootstrap = bootstrap
    }

    /// The JSON text of the object of `entries` and `bootstrap` the UniFFI
    /// member `nodeListJson` carries.
    ///
    /// - Throws: `EncodingError` if the encoder fails, or
    ///   ``ScpError/Validation(msg:code:)`` with `SCP-VALID-7000` if its
    ///   output is not UTF-8.
    func jsonText() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let text = try String(bytes: encoder.encode(self), encoding: .utf8) else {
            throw ScpError.Validation(msg: "the node list did not encode to UTF-8 JSON", code: "SCP-VALID-7000")
        }
        return text
    }
}

/// What ``SCP/contextNodeList(context:)`` reads for one context.
public struct ContextNodeLists: Decodable, Equatable, Hashable, Sendable {
    /// The genesis member `node_list` decoded from the context's `c`, or `nil`.
    public let genesis: ContextNodeList?
    /// The governance state's `node_list`, the list in force, or `nil`.
    public let inForce: ContextNodeList?
    /// `params_hash`, SHA-256 of `c`, as lowercase hexadecimal.
    public let paramsHash: String

    private enum CodingKeys: String, CodingKey {
        case genesis
        case inForce = "in_force"
        case paramsHash = "params_hash"
    }

    /// Decodes the JSON text the bridge's `contextNodeList` returns.
    ///
    /// - Throws: ``ScpError/Validation(msg:code:)`` with `SCP-VALID-7000`
    ///   when the text is not that JSON.
    static func fromBridge(_ json: String) throws -> ContextNodeLists {
        do {
            return try JSONDecoder().decode(ContextNodeLists.self, from: Data(json.utf8))
        } catch {
            throw ScpError.Validation(
                msg: "contextNodeList returned JSON the SDK cannot read: \(error)",
                code: "SCP-VALID-7000"
            )
        }
    }
}
