import Foundation

// ScpError is defined by UniFFI in ScpBindings.swift. The generated enum uses
// uppercase case names: .Identity, .Context, .Permission, .Crypto, .Transport,
// .Outlet, .Validation — each with (msg: String, code: String). UniFFI also
// provides the Foundation.LocalizedError conformance of ScpError.
//
// This file holds the outlet error taxonomy of spec 05 §5.4.4, "Outlet Error
// Taxonomy" (story SCP-OUT-031): the eight-class ``OutletError`` enum, the
// mapper that turns a bridge ``ScpError/Outlet(msg:code:)`` in the
// `SCP-OUTLET-6100..6179` block into it, the descriptor reader and writer the
// cross-SDK fixture file `tests/conformance/vectors/outlet_error_fixtures.json`
// exercises, the message redactor, and the ``CatalogKey`` newtype.

// MARK: - OutletErrorClass

/// One of the eight root classes of an outlet error (spec 05 §5.4.4; Rust
/// `OutletErrorClass` in `crates/scp-protocol/src/context/outlets/errors.rs`).
///
/// Each class owns ten codes of the `SCP-OUTLET-6100..6179` block, in
/// declaration order: `protocol` owns `6100..6109`, `authorization` owns
/// `6110..6119`, and so on to `governance`, which owns `6170..6179`. The raw
/// value is the class's wire name.
public nonisolated enum OutletErrorClass: String, Sendable, Hashable, CaseIterable {
    case `protocol`
    case authorization
    case input
    case execution
    case output
    case economic
    case transport
    case governance

    /// The class whose ten-code sub-range holds `code`, or `nil` when `code` is
    /// not an `SCP-OUTLET-NNNN` code inside `6100..6179`.
    public init?(owningCode code: String) {
        guard let number = outletCodeNumber(code), (6100 ... 6179).contains(number) else {
            return nil
        }
        self = Self.allCases[(number - 6100) / 10]
    }

    /// The `detail.shape` tags the §5.4.4 per-class detail table allows for
    /// this class (Rust `OutletErrorClass::expected_detail`). Input and Output
    /// share `field-violation`.
    public var detailShapes: Set<String> {
        switch self {
        case .protocol:
            return ["protocol"]
        case .authorization:
            return ["authorization"]
        case .input, .output:
            return ["field-violation"]
        case .execution:
            return ["execution-timeout", "execution-panic"]
        case .economic:
            return ["economic-insufficient", "economic-adapter"]
        case .transport:
            return ["transport-rate-limit", "transport-relay"]
        case .governance:
            return ["governance"]
        }
    }
}

/// The decimal number of an `SCP-OUTLET-NNNN` code, or `nil` for any other
/// string.
private func outletCodeNumber(_ code: String) -> Int? {
    let prefix = "SCP-OUTLET-"
    guard code.hasPrefix(prefix) else {
        return nil
    }
    let digits = code.utf8.dropFirst(prefix.utf8.count)
    guard digits.count == 4, digits.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }) else {
        return nil
    }
    return digits.reduce(0) { $0 * 10 + Int($1 - UInt8(ascii: "0")) }
}

// MARK: - RetryPolicy

/// A non-negative delay in the `{secs, nanos}` form Rust's `Duration` takes
/// on the wire.
public nonisolated struct RetryDelay: Sendable, Hashable {
    /// Whole seconds.
    public let secs: UInt64
    /// Nanoseconds past `secs`, in `0..<1_000_000_000`.
    public let nanos: UInt32

    /// Builds a delay.
    ///
    /// - Throws: ``OutletErrorDescriptorError/malformedField(field:reason:)``
    ///   when `nanos` is `1_000_000_000` or more, because Rust normalizes such
    ///   a value into `secs` and a round trip would then change the field.
    public init(secs: UInt64, nanos: UInt32) throws {
        guard nanos < 1_000_000_000 else {
            throw OutletErrorDescriptorError.malformedField(field: "nanos", reason: "must be below 1000000000")
        }
        self.secs = secs
        self.nanos = nanos
    }

    /// The delay in seconds.
    public var timeInterval: TimeInterval {
        TimeInterval(secs) + TimeInterval(nanos) / 1_000_000_000
    }
}

/// The retry guidance an outlet error carries (spec 05 §5.4.4, envelope tag 5).
public nonisolated enum RetryPolicy: Sendable, Hashable {
    /// The failure is permanent; a retry reproduces it.
    case never
    /// The operation is idempotent and the failure transient; retry now.
    case immediate
    /// Retry after `delay`.
    case after(delay: RetryDelay)
    /// Retry with a backoff curve the caller picks inside `[min, max]`.
    case withBackoff(min: RetryDelay, max: RetryDelay)
}

// MARK: - ContextHop

/// One cross-context boundary an outlet error crossed (spec 05 §5.4.4,
/// "Cross-context wrapping"; envelope tag 8).
///
/// `hopIndex` `0` is the outermost caller's context. `wrappedCode` is the code
/// the caller at this hop received, before any outer hop wrapped it.
public nonisolated struct ContextHop: Sendable, Hashable {
    /// The id of the context whose caller wrapped the error: 64 lowercase hex
    /// characters.
    public let contextId: String
    /// The hop's slot in the chain, counted from the outermost caller.
    public let hopIndex: UInt16
    /// The `SCP-OUTLET-6100..6199` code the caller at this hop received.
    public let wrappedCode: String

    /// Builds a hop.
    ///
    /// - Throws: ``OutletErrorDescriptorError/malformedField(field:reason:)``
    ///   (`SCP-VALID-7005`) when `contextId` is not 64 lowercase hex characters
    ///   or `wrappedCode` is not an `SCP-OUTLET-6100..6199` code
    ///   (`.docs/standards/sdk-common.md`, outlet error contract).
    public init(contextId: String, hopIndex: UInt16, wrappedCode: String) throws {
        guard isContextIdHex(contextId) else {
            throw malformed("context_id", contextIdReason)
        }
        guard isChainWrappedCode(wrappedCode) else {
            throw malformed("wrapped_code", wrappedCodeReason)
        }
        self.contextId = contextId
        self.hopIndex = hopIndex
        self.wrappedCode = wrappedCode
    }
}

private let contextIdReason = "must be 64 lowercase hex characters"
private let wrappedCodeReason = "must be an SCP-OUTLET-6100..6199 code"

/// Whether `value` is 64 lowercase hex characters, the form of a hop's
/// `context_id`.
private func isContextIdHex(_ value: String) -> Bool {
    value.utf8.count == 64 && value.utf8.allSatisfy { hexNibble($0) != nil }
}

/// Whether `code` is an `SCP-OUTLET-6100..6199` code, the form of a hop's
/// `wrapped_code`.
private func isChainWrappedCode(_ code: String) -> Bool {
    guard let number = outletCodeNumber(code) else {
        return false
    }
    return (6100 ... 6199).contains(number)
}

// MARK: - OutletErrorDetail

/// The kind of relay URL a Transport-class detail names. §5.4.4 forbids a raw
/// URL in an error, so the detail carries this category.
public nonisolated enum RelayUrlKind: String, Sendable, Hashable, CaseIterable {
    /// A `wss://` relay.
    case wss
    /// A loopback `ws://` relay.
    case wsLoopback = "ws-loopback"
    /// A relay URL of a kind the emitter did not recognise.
    case unknown
}

/// The typed per-class detail of an outlet error (spec 05 §5.4.4 per-class
/// detail table; Rust `DetailBody`). Each case is one `shape` tag.
public nonisolated enum OutletErrorDetail: Sendable, Hashable {
    /// Shape `protocol`: the violated rule.
    case `protocol`(rule: String)
    /// Shape `authorization`: the denied capability.
    case authorization(capability: String)
    /// Shape `field-violation` (Input and Output classes): a JSON Pointer into
    /// the payload and the violation tag.
    case fieldViolation(fieldPath: String, violation: String)
    /// Shape `execution-timeout`: milliseconds elapsed before the timeout.
    case executionTimeout(elapsedMs: UInt64)
    /// Shape `execution-panic`: the 32-byte SHA-256 of a stable panic location.
    case executionPanic(panicLocationHash: [UInt8])
    /// Shape `economic-insufficient`: the amount needed, in the smallest unit
    /// of `currency`.
    case economicInsufficient(needed: UInt64, currency: String)
    /// Shape `economic-adapter`: the failing payment adapter.
    case economicAdapter(adapterId: String)
    /// Shape `transport-rate-limit`: seconds until a call would be accepted.
    case transportRateLimit(retryAfterSecs: UInt32)
    /// Shape `transport-relay`: the kind of the unavailable relay.
    case transportRelay(relayUrlKind: RelayUrlKind)
    /// Shape `governance`: the governance action.
    case governance(action: String)

    /// The wire `shape` tag of this detail.
    public var shape: String {
        switch self {
        case .protocol:
            return "protocol"
        case .authorization:
            return "authorization"
        case .fieldViolation:
            return "field-violation"
        case .executionTimeout:
            return "execution-timeout"
        case .executionPanic:
            return "execution-panic"
        case .economicInsufficient:
            return "economic-insufficient"
        case .economicAdapter:
            return "economic-adapter"
        case .transportRateLimit:
            return "transport-rate-limit"
        case .transportRelay:
            return "transport-relay"
        case .governance:
            return "governance"
        }
    }
}

/// Every `shape` tag of ``OutletErrorDetail``.
private let allDetailShapes: Set<String> = OutletErrorClass.allCases.reduce(into: Set<String>()) {
    $0.formUnion($1.detailShapes)
}

// MARK: - OutletErrorInfo

/// The fields every outlet error carries (spec 05 §5.4.4), whichever class it
/// belongs to.
///
/// The SDK builds an `OutletErrorInfo` in three places: the bridge-error
/// mapper (``OutletError/fromBridge(_:)``), the descriptor reader
/// (``OutletError/fromDescriptor(_:)``), and the SDK's own checks (an invalid
/// ``Credit``, a stream gap). The bridge's `[<code>] <class>: <slug>` message
/// carries no retry policy, detail, source chain, pad nonce or registration
/// event id, so an error the mapper built reports each as `nil`.
///
/// ``message``, ``description`` and the reflection mirror print the message
/// after ``OutletError/redact(_:)`` replaced every email address and every DID
/// with `[redacted]`. No public member returns the message unredacted.
public nonisolated struct OutletErrorInfo: Sendable, Hashable {
    /// The `SCP-OUTLET-NNNN` code.
    public let code: String
    /// The dot-separated condition name.
    public let slug: String
    /// The class that owns ``code``.
    public let `class`: OutletErrorClass
    /// The retry guidance, or `nil` when the source of the error did not carry
    /// one (a bridge error).
    public let retry: RetryPolicy?
    /// The per-class detail, or `nil` when the error carries none.
    public let detail: OutletErrorDetail?
    /// The cross-context hops, outermost first, or `nil` when the source of
    /// the error did not carry a chain (a bridge error, an error the SDK
    /// raised itself).
    public let sourceChain: [ContextHop]?
    /// The 16-byte envelope pad nonce (tag 11), when the source carried one.
    public let padNonce: [UInt8]?
    /// The 32-byte registration event id (tag 12), when the source carried one.
    public let registrationEventId: [UInt8]?
    /// The message as the source delivered it. Only the SDK's internal
    /// descriptor writer reads it; every public form redacts it.
    let unredactedMessage: String

    init(
        code: String,
        slug: String,
        class errorClass: OutletErrorClass,
        retry: RetryPolicy?,
        detail: OutletErrorDetail?,
        sourceChain: [ContextHop]? = nil,
        padNonce: [UInt8]? = nil,
        registrationEventId: [UInt8]? = nil,
        message: String
    ) {
        self.code = code
        self.slug = slug
        self.class = errorClass
        self.retry = retry
        self.detail = detail
        self.sourceChain = sourceChain
        self.padNonce = padNonce
        self.registrationEventId = registrationEventId
        unredactedMessage = message
    }

    /// The developer-facing message, with every email address and every DID
    /// replaced by `[redacted]`.
    public var message: String {
        OutletError.redact(unredactedMessage)
    }
}

extension OutletErrorInfo: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "code": code,
                "slug": slug,
                "class": self.class.rawValue,
                "retry": retry as Any,
                "detail": detail as Any,
                "sourceChain": sourceChain as Any,
                "message": message
            ],
            displayStyle: .struct
        )
    }

    public var description: String {
        message
    }

    public var debugDescription: String {
        redactedDescription(of: self)
    }
}

// MARK: - OutletError

/// An outlet failure, typed by its spec 05 §5.4.4 class.
///
/// Each case is one of the eight classes and carries the error's
/// ``OutletErrorInfo``. The Input class carries an ``OutletInputFailure`` so an
/// invalid credit grant has its own case, ``OutletInputFailure/invalidGrant(_:)``.
/// One `catch let error as OutletError` handles every class; a `catch
/// OutletError.outletAuthorizationError` handles one.
///
/// The outlet namespaces (``OutletNamespace``, ``InvocationHandle``,
/// ``StreamingSagaHandle``) throw an ``OutletError`` for every bridge
/// ``ScpError/Outlet(msg:code:)`` whose whole message is
/// `[<code>] <class>: <slug>` for an allocated code (see
/// ``fromBridge(_:)``). Every other ``ScpError/Outlet(msg:code:)`` and every
/// saga terminal (``ScpError/SagaAborted(msg:code:retryAfterMs:)``,
/// ``ScpError/SagaNeedsRepair(msg:code:sagaId:)``,
/// ``ScpError/SagaBusy(msg:code:contendedContext:)``) reaches the caller as
/// the same generated case with its message redacted by ``redact(_:)``; any
/// other bridge error reaches the caller unchanged.
public nonisolated enum OutletError: Error, Sendable, Hashable {
    /// Protocol class, `SCP-OUTLET-6100..6109`.
    case outletProtocolError(OutletErrorInfo)
    /// Authorization class, `SCP-OUTLET-6110..6119`.
    case outletAuthorizationError(OutletErrorInfo)
    /// Input class, `SCP-OUTLET-6120..6129`.
    case outletInputError(OutletInputFailure)
    /// Execution class, `SCP-OUTLET-6130..6139`.
    case outletExecutionError(OutletErrorInfo)
    /// Output class, `SCP-OUTLET-6140..6149`.
    case outletOutputError(OutletErrorInfo)
    /// Economic class, `SCP-OUTLET-6150..6159`.
    case outletEconomicError(OutletErrorInfo)
    /// Transport class, `SCP-OUTLET-6160..6169`.
    case outletTransportError(OutletErrorInfo)
    /// Governance class, `SCP-OUTLET-6170..6179`.
    case outletGovernanceError(OutletErrorInfo)

    /// The fields of this error.
    public var info: OutletErrorInfo {
        switch self {
        case let .outletProtocolError(info),
             let .outletAuthorizationError(info),
             let .outletExecutionError(info),
             let .outletOutputError(info),
             let .outletEconomicError(info),
             let .outletTransportError(info),
             let .outletGovernanceError(info):
            return info
        case let .outletInputError(failure):
            return failure.info
        }
    }

    /// The `SCP-OUTLET-NNNN` code.
    public var code: String {
        info.code
    }

    /// The dot-separated condition name.
    public var slug: String {
        info.slug
    }

    /// The class that owns ``code``.
    public var `class`: OutletErrorClass {
        info.class
    }

    /// The retry guidance, or `nil` for an error the bridge mapper built.
    public var retry: RetryPolicy? {
        info.retry
    }

    /// The per-class detail, or `nil`.
    public var detail: OutletErrorDetail? {
        info.detail
    }

    /// The cross-context hops, outermost first, or `nil` when the source did
    /// not carry a chain.
    public var sourceChain: [ContextHop]? {
        info.sourceChain
    }

    /// The developer-facing message, redacted by ``redact(_:)``.
    public var message: String {
        info.message
    }

    /// Wraps `info` in the case of its class. An Input-class error whose slug
    /// is `input.invalid-grant` becomes ``OutletInputFailure/invalidGrant(_:)``.
    static func make(_ info: OutletErrorInfo) -> OutletError {
        switch info.class {
        case .protocol:
            return .outletProtocolError(info)
        case .authorization:
            return .outletAuthorizationError(info)
        case .input:
            return .outletInputError(info.slug == invalidGrantSlug ? .invalidGrant(info) : .violation(info))
        case .execution:
            return .outletExecutionError(info)
        case .output:
            return .outletOutputError(info)
        case .economic:
            return .outletEconomicError(info)
        case .transport:
            return .outletTransportError(info)
        case .governance:
            return .outletGovernanceError(info)
        }
    }
}

/// The slug §5.4.4 registers for a credit grant outside the `u32` range.
let invalidGrantSlug = "input.invalid-grant"

/// The Input-class failures of an ``OutletError``.
public nonisolated enum OutletInputFailure: Sendable, Hashable {
    /// An input schema, size, type or range violation.
    case violation(OutletErrorInfo)
    /// A credit grant outside the valid non-zero `u32` range (code
    /// `SCP-OUTLET-6120`, slug `input.invalid-grant`). ``Credit/init(_:)``
    /// throws it for `0`.
    case invalidGrant(OutletErrorInfo)

    /// The fields of this failure.
    public var info: OutletErrorInfo {
        switch self {
        case let .violation(info), let .invalidGrant(info):
            return info
        }
    }
}

extension OutletError: LocalizedError, CustomStringConvertible, CustomDebugStringConvertible {
    public var errorDescription: String? {
        info.message
    }

    public var description: String {
        info.message
    }

    public var debugDescription: String {
        "OutletError.outlet\(self.class.rawValue.prefix(1).uppercased())\(self.class.rawValue.dropFirst())Error(\(info.debugDescription))"
    }
}

// MARK: - Errors the SDK raises itself

extension OutletError {
    /// A Protocol-class violation the SDK detected: a second concurrent
    /// consumer of one stream, a stream that closed without an `End` chunk, or
    /// a malformed chunk from the bridge.
    static func localProtocolViolation(_ message: String) -> OutletError {
        .outletProtocolError(OutletErrorInfo(
            code: "SCP-OUTLET-6100",
            slug: "protocol.violation",
            class: .protocol,
            retry: .never,
            detail: nil,
            message: message
        ))
    }

    /// A control-plane call on a stream that already reached its terminal
    /// chunk (spec 05 §5.4.5, the `InvocationHandle` lifecycle guard).
    static func localStreamAlreadyClosed(_ message: String) -> OutletError {
        .outletProtocolError(OutletErrorInfo(
            code: "SCP-OUTLET-6101",
            slug: "protocol.stream-already-closed",
            class: .protocol,
            retry: .never,
            detail: nil,
            message: message
        ))
    }

    /// A gap in a stream's chunk sequence that the SDK's drain detected (spec
    /// 05 §5.4.5, "Ordering and gaps"). §5.4.4 gives the code `Immediate`
    /// retry: the caller reruns the invocation.
    static func localStreamGap(_ message: String) -> OutletError {
        .outletExecutionError(OutletErrorInfo(
            code: "SCP-OUTLET-6131",
            slug: "execution.stream-gap",
            class: .execution,
            retry: .immediate,
            detail: nil,
            message: message
        ))
    }

    /// A credit grant outside the non-zero `u32` range.
    static func localInvalidGrant(grant: UInt32) -> OutletError {
        .outletInputError(.invalidGrant(OutletErrorInfo(
            code: "SCP-OUTLET-6120",
            slug: invalidGrantSlug,
            class: .input,
            retry: .never,
            detail: .fieldViolation(fieldPath: "/grant", violation: "range"),
            message: "Credit must be a non-zero u32 grant (§5.4.5), got \(grant)"
        )))
    }
}

// MARK: - Bridge error mapper

/// The fifteen allocated `SCP-OUTLET-6100..6199` codes of the §5.4.4 registry (Rust
/// `ALL_CODES` in `crates/scp-protocol/src/context/outlets/error_codes.rs`).
/// The fixture file carries one fixture per allocated code, and
/// `OutletErrorConformanceTests` compares the two sets.
let allocatedOutletCodes: Set<String> = [
    "SCP-OUTLET-6100", "SCP-OUTLET-6101",
    "SCP-OUTLET-6110", "SCP-OUTLET-6114", "SCP-OUTLET-6115",
    "SCP-OUTLET-6120",
    "SCP-OUTLET-6130", "SCP-OUTLET-6131", "SCP-OUTLET-6132", "SCP-OUTLET-6133", "SCP-OUTLET-6135",
    "SCP-OUTLET-6140",
    "SCP-OUTLET-6150",
    "SCP-OUTLET-6160",
    "SCP-OUTLET-6170"
]

public extension OutletError {
    /// The ``OutletError`` a bridge outlet error stands for, or `nil`.
    ///
    /// The bridges render an outlet taxonomy error as
    /// ``ScpError/Outlet(msg:code:)`` whose message is
    /// `[<code>] <class>: <slug>` (the Rust `ContextError::Outlet` display).
    /// This returns the case of `<class>`, with the code and the slug, only
    /// when the whole message has that form: `<code>` is the error's code and
    /// one of the fifteen allocated codes, `<class>` is the wire name of the
    /// class whose ten-code range holds the code, and `<slug>` matches the
    /// §5.4.4 slug regex up to the end of the message. The bridge text carries
    /// no retry policy, detail, source chain, pad nonce or registration event
    /// id, so each is `nil`.
    ///
    /// Returns `nil` for every other error, so the caller keeps the generated
    /// ``ScpError`` (`.docs/standards/sdk-common.md`, outlet error contract).
    static func fromBridge(_ error: ScpError) -> OutletError? {
        guard case let .Outlet(msg, code) = error,
              allocatedOutletCodes.contains(code),
              let errorClass = OutletErrorClass(owningCode: code)
        else {
            return nil
        }
        let prefix = "[\(code)] \(errorClass.rawValue): "
        guard msg.utf8.starts(with: prefix.utf8),
              let slug = String(msg.utf8.dropFirst(prefix.utf8.count)),
              isValidCatalogKey(slug)
        else {
            return nil
        }
        return make(OutletErrorInfo(
            code: code,
            slug: slug,
            class: errorClass,
            retry: nil,
            detail: nil,
            message: msg
        ))
    }
}

/// The error the SDK throws for a bridge error: the ``OutletError``
/// ``OutletError/fromBridge(_:)`` builds; else, for an
/// ``ScpError/Outlet(msg:code:)`` or a saga terminal, the same generated case
/// rebuilt with its message redacted by ``OutletError/redact(_:)``; else
/// `error` itself.
func outletBridgeError(_ error: ScpError) -> any Error {
    if let mapped = OutletError.fromBridge(error) {
        return mapped
    }
    switch error {
    case let .Outlet(msg, code):
        return ScpError.Outlet(msg: OutletError.redact(msg), code: code)
    case let .SagaAborted(msg, code, retryAfterMs):
        return ScpError.SagaAborted(msg: OutletError.redact(msg), code: code, retryAfterMs: retryAfterMs)
    case let .SagaNeedsRepair(msg, code, sagaId):
        return ScpError.SagaNeedsRepair(msg: OutletError.redact(msg), code: code, sagaId: sagaId)
    case let .SagaBusy(msg, code, contendedContext):
        return ScpError.SagaBusy(msg: OutletError.redact(msg), code: code, contendedContext: contendedContext)
    default:
        return error
    }
}

/// Runs `body` and rethrows a bridge ``ScpError`` as
/// `outletBridgeError(_:)` translates it. Every other error propagates
/// unchanged.
func translatingOutletErrors<T>(_ body: () async throws -> T) async throws -> T {
    do {
        return try await body()
    } catch let error as ScpError {
        throw outletBridgeError(error)
    }
}

// MARK: - Message redaction

public extension OutletError {
    /// The text that replaces each email address and each DID.
    static let redactionMarker = "[redacted]"

    /// `message` with every email address
    /// (`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`) and every DID
    /// (`did:<method>:<id>`, method `[a-z0-9]+`, id `[A-Za-z0-9._:%-]+`)
    /// replaced by ``redactionMarker``.
    ///
    /// Story SCP-OUT-031 requires each SDK to apply this pass to the
    /// developer-facing message before a log line prints it.
    ///
    /// Emails are found in one forward pass, so the time is linear in the
    /// length of `message`; the email regular expression backtracks over
    /// every start in a long run of local-part characters. The DID pattern is
    /// linear as a regular expression: a match starts only at a `did:`
    /// literal, the method run holds no `:` so it ends before the next `did:`
    /// begins, and a match consumes its id run. It matches Unicode scalars,
    /// not grapheme clusters, so a combining mark after an identifier
    /// character leaves no character of the identifier visible, as in the
    /// other three SDKs.
    static func redact(_ message: String) -> String {
        let did = #/did:[a-z0-9]+:[A-Za-z0-9._:%-]+/#.matchingSemantics(.unicodeScalar)
        return redactEmails(message).replacing(did, with: redactionMarker)
    }
}

/// `[A-Za-z]`.
private func isAsciiLetter(_ byte: UInt8) -> Bool {
    (0x41 ... 0x5A).contains(byte) || (0x61 ... 0x7A).contains(byte)
}

/// `[A-Za-z0-9.-]`, a character of an email's domain.
private func isEmailDomainByte(_ byte: UInt8) -> Bool {
    isAsciiLetter(byte) || (0x30 ... 0x39).contains(byte) || byte == 0x2E || byte == 0x2D
}

/// `[A-Za-z0-9._%+-]`, a character of an email's local part.
private func isEmailLocalByte(_ byte: UInt8) -> Bool {
    isEmailDomainByte(byte) || byte == 0x5F || byte == 0x25 || byte == 0x2B
}

/// The end of the email whose domain starts at `start` (just after its
/// `@`), or `nil`. The domain is the longest `[A-Za-z0-9.-]+\.[A-Za-z]{2,}`
/// prefix of the run of domain bytes at `start`: the run's last `.` that has
/// a byte before it in the run and two letters after it, then every letter
/// that follows. One backward pass over the run.
private func emailDomainEnd(_ bytes: [UInt8], from start: Int) -> Int? {
    var run = start
    while run < bytes.count, isEmailDomainByte(bytes[run]) {
        run += 1
    }
    guard let dot = stride(from: run - 3, to: start, by: -1).first(where: {
        bytes[$0] == 0x2E && isAsciiLetter(bytes[$0 + 1]) && isAsciiLetter(bytes[$0 + 2])
    }) else {
        return nil
    }
    var end = dot + 1
    while end < run, isAsciiLetter(bytes[end]) {
        end += 1
    }
    return end
}

/// `text` with every match of the SCP-OUT-031 email pattern
/// `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` replaced by
/// ``OutletError/redactionMarker``, leftmost first, in one forward pass over
/// the UTF-8 bytes. Every byte the pattern names is ASCII, so a span always
/// starts and ends on a character boundary.
private func redactEmails(_ text: String) -> String {
    let bytes = Array(text.utf8)
    let utf8 = text.utf8
    // Every offset this function asks for is at or after the last one, so the
    // cursor walks the text once.
    var cursor = (offset: 0, index: utf8.startIndex)
    func utf8Index(at offset: Int) -> String.Index {
        cursor = (offset, utf8.index(cursor.index, offsetBy: offset - cursor.offset))
        return cursor.index
    }
    func slice(from start: Int, to end: Int) -> Substring {
        let lower = utf8Index(at: start)
        return Substring(utf8[lower ..< utf8Index(at: end)])
    }
    var out = ""
    out.reserveCapacity(bytes.count)
    var kept = 0
    var position = 0
    while position < bytes.count {
        guard isEmailLocalByte(bytes[position]) else {
            position += 1
            continue
        }
        let localStart = position
        while position < bytes.count, isEmailLocalByte(bytes[position]) {
            position += 1
        }
        if position < bytes.count, bytes[position] == 0x40, let end = emailDomainEnd(bytes, from: position + 1) {
            out += slice(from: kept, to: localStart)
            out += OutletError.redactionMarker
            kept = end
            position = end
        }
    }
    out += slice(from: kept, to: bytes.count)
    return out
}

// MARK: - Descriptor reader and writer

/// Why ``OutletError/fromDescriptor(_:)`` refused a descriptor. Every case
/// carries the validation code ``code``, `SCP-VALID-7005`
/// (`.docs/standards/sdk-common.md`, outlet error contract).
public nonisolated enum OutletErrorDescriptorError: Error, Sendable, Hashable {
    /// `field` is absent, has the wrong JSON type, or holds a value outside
    /// its domain; `reason` says which.
    case malformedField(field: String, reason: String)
    /// The descriptor's `class` does not own its `code`'s sub-range.
    case classDoesNotOwnCode(class: OutletErrorClass, code: String)
    /// The descriptor's `detail.shape` is a §5.4.4 shape that `class` does not
    /// allow.
    case detailShapeMismatch(class: OutletErrorClass, shape: String)

    /// The validation code of every descriptor refusal.
    public static let validationCode = "SCP-VALID-7005"

    /// The validation code of this refusal, ``validationCode``.
    public var code: String {
        Self.validationCode
    }
}

extension OutletErrorDescriptorError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case let .malformedField(field, reason):
            return "[\(code)] \(field) \(reason)"
        case let .classDoesNotOwnCode(errorClass, outletCode):
            return "[\(code)] class \(errorClass.rawValue) does not own \(outletCode)"
        case let .detailShapeMismatch(errorClass, shape):
            return "[\(code)] class \(errorClass.rawValue) does not allow detail shape \(shape)"
        }
    }
}

/// The descriptor keys ``OutletError/fromDescriptor(_:)`` reads.
private let descriptorFields: Set<String> = [
    "code", "slug", "class", "message", "retry", "detail", "source_chain", "pad_nonce", "registration_event_id"
]

/// The fixture-file marker keys ``OutletError/fromDescriptor(_:)`` accepts and
/// ignores.
private let descriptorMarkers: Set<String> = ["name", "malformed", "supplementary"]

/// The upper bound on a descriptor message, the §5.4.4 catalog template cap
/// (Rust `MESSAGE_MAX_BYTES`).
private let descriptorMessageMaxBytes = 1024

/// The upper bound on a source chain (Rust `MAX_TRAIL_PAD_DEPTH`).
private let descriptorSourceChainMaxHops = 16

public extension OutletError {
    /// Builds an error from one descriptor, the JSON object form of an outlet
    /// error that `tests/conformance/vectors/outlet_error_fixtures.json` uses.
    ///
    /// The descriptor holds `code`, `slug`, `class`, `message` and `retry`, and
    /// may hold `detail`, `source_chain`, `pad_nonce` (32 lowercase hex
    /// digits) and `registration_event_id` (64 lowercase hex digits). A
    /// duration is `{"secs": u64, "nanos": u32}`. The marker keys `name`,
    /// `malformed` and `supplementary` are ignored.
    ///
    /// The reader enforces the caps of the outlet error contract
    /// (`.docs/standards/sdk-common.md`): at most 16 hops in the source chain,
    /// each `hop_index` equal to its slot, each `wrapped_code` an
    /// `SCP-OUTLET-6100..6199` code, each `context_id` 64 lowercase hex characters,
    /// a message of at most 1024 UTF-8 bytes, each detail string at most 1024
    /// UTF-8 bytes, and a backoff `min` at most its `max`.
    ///
    /// - Throws: an ``OutletErrorDescriptorError`` (code `SCP-VALID-7005`):
    ///   ``OutletErrorDescriptorError/classDoesNotOwnCode(class:code:)``
    ///   when `class` does not own `code`'s sub-range;
    ///   ``OutletErrorDescriptorError/detailShapeMismatch(class:shape:)`` when
    ///   `detail.shape` is not a shape the class allows; and
    ///   ``OutletErrorDescriptorError/malformedField(field:reason:)`` for an
    ///   unknown key, an absent required key, a wrong JSON type, a value
    ///   outside its domain, or a broken cap.
    static func fromDescriptor(_ descriptor: JSONValue) throws -> OutletError {
        guard case let .object(fields) = descriptor else {
            throw malformed("descriptor", "must be a JSON object")
        }
        if let unknown = fields.keys.sorted().first(where: { !descriptorFields.contains($0) && !descriptorMarkers.contains($0) }) {
            throw malformed(unknown, "is not a descriptor field")
        }
        let code = try requiredString(fields, "code", path: "code")
        guard let codeClass = OutletErrorClass(owningCode: code) else {
            throw malformed("code", "\(code) is not an SCP-OUTLET code in 6100..6179")
        }
        let classWire = try requiredString(fields, "class", path: "class")
        guard let errorClass = OutletErrorClass(rawValue: classWire) else {
            throw malformed("class", "\(classWire) is not an outlet error class")
        }
        guard errorClass == codeClass else {
            throw OutletErrorDescriptorError.classDoesNotOwnCode(class: errorClass, code: code)
        }
        let slug = try requiredString(fields, "slug", path: "slug")
        guard isValidCatalogKey(slug) else {
            throw malformed("slug", "does not match the §5.4.4 slug regex")
        }
        let message = try requiredString(fields, "message", path: "message")
        guard message.utf8.count <= descriptorMessageMaxBytes else {
            throw malformed("message", "exceeds \(descriptorMessageMaxBytes) bytes")
        }
        return try make(OutletErrorInfo(
            code: code,
            slug: slug,
            class: errorClass,
            retry: parseRetry(fields["retry"]),
            detail: parseDetail(fields["detail"], errorClass: errorClass),
            sourceChain: parseSourceChain(fields["source_chain"]),
            padNonce: parseOptionalHex(fields["pad_nonce"], path: "pad_nonce", byteCount: 16),
            registrationEventId: parseOptionalHex(fields["registration_event_id"], path: "registration_event_id", byteCount: 32),
            message: message
        ))
    }
}

extension OutletError {
    /// Writes this error back as a descriptor that ``fromDescriptor(_:)``
    /// reads.
    ///
    /// The descriptor carries the message as the source delivered it, without
    /// redaction, so a descriptor round trip preserves every field. It is
    /// internal to the SDK and its tests, because no public API returns the
    /// unredacted message (`.docs/standards/sdk-common.md`, outlet error
    /// contract). A key whose value is absent (`retry`, `detail`,
    /// `source_chain`, `pad_nonce`, `registration_event_id`) is omitted.
    func descriptor() -> JSONValue {
        let info = self.info
        var out: [String: JSONValue] = [
            "code": .string(info.code),
            "slug": .string(info.slug),
            "class": .string(info.class.rawValue),
            "message": .string(info.unredactedMessage)
        ]
        if let retry = info.retry {
            out["retry"] = retryDescriptor(retry)
        }
        if let detail = info.detail {
            out["detail"] = detailDescriptor(detail)
        }
        if let sourceChain = info.sourceChain {
            out["source_chain"] = .array(sourceChain.map { hop -> JSONValue in
                .object([
                    "context_id": .string(hop.contextId),
                    "hop_index": jsonInteger(UInt64(hop.hopIndex)),
                    "wrapped_code": .string(hop.wrappedCode)
                ])
            })
        }
        if let padNonce = info.padNonce {
            out["pad_nonce"] = .string(lowercaseHex(padNonce))
        }
        if let registrationEventId = info.registrationEventId {
            out["registration_event_id"] = .string(lowercaseHex(registrationEventId))
        }
        return .object(out)
    }
}

// MARK: Descriptor parsing helpers

private func malformed(_ field: String, _ reason: String) -> OutletErrorDescriptorError {
    .malformedField(field: field, reason: reason)
}

/// Throws unless `fields` holds exactly the keys in `allowed`.
private func requireExactKeys(_ fields: [String: JSONValue], _ allowed: Set<String>, path: String) throws {
    if let unknown = fields.keys.sorted().first(where: { !allowed.contains($0) }) {
        throw malformed("\(path).\(unknown)", "is not a field of \(path)")
    }
    if let missing = allowed.sorted().first(where: { fields[$0] == nil }) {
        throw malformed("\(path).\(missing)", "is required")
    }
}

private func requiredString(_ fields: [String: JSONValue], _ key: String, path: String) throws -> String {
    guard case let .string(value)? = fields[key] else {
        throw malformed(path, "must be a JSON string")
    }
    return value
}

private func requiredUnsigned(_ fields: [String: JSONValue], _ key: String, path: String, max: UInt64) throws -> UInt64 {
    switch fields[key] {
    case let .integer(value)? where value >= 0 && UInt64(value) <= max:
        return UInt64(value)
    case let .unsignedInteger(value)? where value <= max:
        return value
    default:
        throw malformed(path, "must be an integer in 0...\(max)")
    }
}

private func parseDelay(_ value: JSONValue?, path: String) throws -> RetryDelay {
    guard case let .object(fields)? = value else {
        throw malformed(path, "must be a {secs, nanos} object")
    }
    try requireExactKeys(fields, ["secs", "nanos"], path: path)
    let secs = try requiredUnsigned(fields, "secs", path: "\(path).secs", max: UInt64.max)
    let nanos = try requiredUnsigned(fields, "nanos", path: "\(path).nanos", max: 999_999_999)
    return try RetryDelay(secs: secs, nanos: UInt32(nanos))
}

private func parseRetry(_ value: JSONValue?) throws -> RetryPolicy {
    guard case let .object(fields)? = value else {
        throw malformed("retry", "must be a JSON object")
    }
    let policy = try requiredString(fields, "policy", path: "retry.policy")
    switch policy {
    case "never":
        try requireExactKeys(fields, ["policy"], path: "retry")
        return .never
    case "immediate":
        try requireExactKeys(fields, ["policy"], path: "retry")
        return .immediate
    case "after":
        try requireExactKeys(fields, ["policy", "delay"], path: "retry")
        return try .after(delay: parseDelay(fields["delay"], path: "retry.delay"))
    case "with-backoff":
        try requireExactKeys(fields, ["policy", "min", "max"], path: "retry")
        let min = try parseDelay(fields["min"], path: "retry.min")
        let max = try parseDelay(fields["max"], path: "retry.max")
        guard (min.secs, min.nanos) <= (max.secs, max.nanos) else {
            throw malformed("retry.min", "exceeds retry.max")
        }
        return .withBackoff(min: min, max: max)
    default:
        throw malformed("retry.policy", "\(policy) is not never, immediate, after or with-backoff")
    }
}

private func parseDetail(_ value: JSONValue?, errorClass: OutletErrorClass) throws -> OutletErrorDetail? {
    switch value {
    case nil, .null?:
        return nil
    case let .object(fields)?:
        let shape = try requiredString(fields, "shape", path: "detail.shape")
        guard errorClass.detailShapes.contains(shape) else {
            if allDetailShapes.contains(shape) {
                throw OutletErrorDescriptorError.detailShapeMismatch(class: errorClass, shape: shape)
            }
            throw malformed("detail.shape", "\(shape) is not a §5.4.4 detail shape")
        }
        return try parseDetailBody(shape: shape, fields: fields)
    default:
        throw malformed("detail", "must be a JSON object")
    }
}

/// Reads the fields of a detail whose `shape` passed the class check.
private func parseDetailBody(shape: String, fields: [String: JSONValue]) throws -> OutletErrorDetail {
    if let detail = try parseTextDetail(shape: shape, fields: fields) {
        return detail
    }
    if let detail = try parseNumericDetail(shape: shape, fields: fields) {
        return detail
    }
    throw malformed("detail.shape", "\(shape) is not a §5.4.4 detail shape")
}

/// Throws unless the detail `fields` hold exactly `names` and `shape`.
private func requireDetailKeys(_ fields: [String: JSONValue], _ names: Set<String>) throws {
    try requireExactKeys(fields, names.union(["shape"]), path: "detail")
}

/// The upper bound on each detail string (`.docs/standards/sdk-common.md`,
/// outlet error contract).
private let detailStringMaxBytes = 1024

private func detailString(_ fields: [String: JSONValue], _ key: String) throws -> String {
    let value = try requiredString(fields, key, path: "detail.\(key)")
    guard value.utf8.count <= detailStringMaxBytes else {
        throw malformed("detail.\(key)", "exceeds \(detailStringMaxBytes) bytes")
    }
    return value
}

/// Reads a detail whose fields are all strings, or returns `nil` for any
/// other shape.
private func parseTextDetail(shape: String, fields: [String: JSONValue]) throws -> OutletErrorDetail? {
    switch shape {
    case "protocol":
        try requireDetailKeys(fields, ["rule"])
        return try .protocol(rule: detailString(fields, "rule"))
    case "authorization":
        try requireDetailKeys(fields, ["capability"])
        return try .authorization(capability: detailString(fields, "capability"))
    case "field-violation":
        try requireDetailKeys(fields, ["field_path", "violation"])
        return try .fieldViolation(fieldPath: detailString(fields, "field_path"), violation: detailString(fields, "violation"))
    case "economic-adapter":
        try requireDetailKeys(fields, ["adapter_id"])
        return try .economicAdapter(adapterId: detailString(fields, "adapter_id"))
    case "transport-relay":
        try requireDetailKeys(fields, ["relay_url_kind"])
        let raw = try detailString(fields, "relay_url_kind")
        guard let kind = RelayUrlKind(rawValue: raw) else {
            throw malformed("detail.relay_url_kind", "\(raw) is not wss, ws-loopback or unknown")
        }
        return .transportRelay(relayUrlKind: kind)
    case "governance":
        try requireDetailKeys(fields, ["action"])
        return try .governance(action: detailString(fields, "action"))
    default:
        return nil
    }
}

/// Reads a detail that holds a number or a byte array, or returns `nil` for
/// any other shape.
private func parseNumericDetail(shape: String, fields: [String: JSONValue]) throws -> OutletErrorDetail? {
    switch shape {
    case "execution-timeout":
        try requireDetailKeys(fields, ["elapsed_ms"])
        return try .executionTimeout(
            elapsedMs: requiredUnsigned(fields, "elapsed_ms", path: "detail.elapsed_ms", max: UInt64.max)
        )
    case "execution-panic":
        try requireDetailKeys(fields, ["panic_location_hash"])
        return try .executionPanic(panicLocationHash: parsePanicLocationHash(fields["panic_location_hash"]))
    case "economic-insufficient":
        try requireDetailKeys(fields, ["needed", "currency"])
        return try .economicInsufficient(
            needed: requiredUnsigned(fields, "needed", path: "detail.needed", max: UInt64.max),
            currency: detailString(fields, "currency")
        )
    case "transport-rate-limit":
        try requireDetailKeys(fields, ["retry_after_secs"])
        let secs = try requiredUnsigned(fields, "retry_after_secs", path: "detail.retry_after_secs", max: UInt64(UInt32.max))
        return .transportRateLimit(retryAfterSecs: UInt32(secs))
    default:
        return nil
    }
}

/// Reads a JSON array of exactly 32 integers in `0...255`.
private func parsePanicLocationHash(_ value: JSONValue?) throws -> [UInt8] {
    guard case let .array(elements)? = value, elements.count == 32 else {
        throw malformed("detail.panic_location_hash", "must be an array of 32 bytes")
    }
    return try elements.map { element -> UInt8 in
        guard case let .integer(number) = element, let byte = UInt8(exactly: number) else {
            throw malformed("detail.panic_location_hash", "must be an array of 32 bytes")
        }
        return byte
    }
}

private func parseSourceChain(_ value: JSONValue?) throws -> [ContextHop]? {
    switch value {
    case nil:
        return nil
    case let .array(entries)?:
        guard entries.count <= descriptorSourceChainMaxHops else {
            throw malformed("source_chain", "holds more than \(descriptorSourceChainMaxHops) hops")
        }
        return try entries.enumerated().map { index, entry -> ContextHop in
            let path = "source_chain[\(index)]"
            guard case let .object(fields) = entry else {
                throw malformed(path, "must be a JSON object")
            }
            try requireExactKeys(fields, ["context_id", "hop_index", "wrapped_code"], path: path)
            let wrappedCode = try requiredString(fields, "wrapped_code", path: "\(path).wrapped_code")
            guard isChainWrappedCode(wrappedCode) else {
                throw malformed("\(path).wrapped_code", wrappedCodeReason)
            }
            let hopIndex = try requiredUnsigned(fields, "hop_index", path: "\(path).hop_index", max: UInt64(UInt16.max))
            guard hopIndex == UInt64(index) else {
                throw malformed("\(path).hop_index", "must equal its slot \(index)")
            }
            let contextId = try requiredString(fields, "context_id", path: "\(path).context_id")
            guard isContextIdHex(contextId) else {
                throw malformed("\(path).context_id", contextIdReason)
            }
            return try ContextHop(contextId: contextId, hopIndex: UInt16(hopIndex), wrappedCode: wrappedCode)
        }
    default:
        throw malformed("source_chain", "must be a JSON array")
    }
}

/// Decodes `byteCount` bytes from lowercase hex, or returns `nil` when
/// `value` is absent.
private func parseOptionalHex(_ value: JSONValue?, path: String, byteCount: Int) throws -> [UInt8]? {
    guard let value else {
        return nil
    }
    guard case let .string(text) = value else {
        throw malformed(path, "must be a lowercase hex string")
    }
    let digits = Array(text.utf8)
    guard digits.count == byteCount * 2 else {
        throw malformed(path, "must be \(byteCount * 2) lowercase hex digits")
    }
    var bytes = [UInt8]()
    bytes.reserveCapacity(byteCount)
    var index = 0
    while index < digits.count {
        guard let high = hexNibble(digits[index]), let low = hexNibble(digits[index + 1]) else {
            throw malformed(path, "must be \(byteCount * 2) lowercase hex digits")
        }
        bytes.append(high << 4 | low)
        index += 2
    }
    return bytes
}

private func hexNibble(_ digit: UInt8) -> UInt8? {
    switch digit {
    case UInt8(ascii: "0") ... UInt8(ascii: "9"):
        return digit - UInt8(ascii: "0")
    case UInt8(ascii: "a") ... UInt8(ascii: "f"):
        return digit - UInt8(ascii: "a") + 10
    default:
        return nil
    }
}

// MARK: Descriptor writing helpers

/// Writes an integer the way ``JSONValue`` decodes it: `.integer` up to
/// `Int64.max`, `.unsignedInteger` above it.
private func jsonInteger(_ value: UInt64) -> JSONValue {
    if let signed = Int64(exactly: value) {
        return .integer(signed)
    }
    return .unsignedInteger(value)
}

private func lowercaseHex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private func delayDescriptor(_ delay: RetryDelay) -> JSONValue {
    .object(["secs": jsonInteger(delay.secs), "nanos": jsonInteger(UInt64(delay.nanos))])
}

private func retryDescriptor(_ retry: RetryPolicy) -> JSONValue {
    switch retry {
    case .never:
        return .object(["policy": "never"])
    case .immediate:
        return .object(["policy": "immediate"])
    case let .after(delay):
        return .object(["policy": "after", "delay": delayDescriptor(delay)])
    case let .withBackoff(min, max):
        return .object(["policy": "with-backoff", "min": delayDescriptor(min), "max": delayDescriptor(max)])
    }
}

private func detailDescriptor(_ detail: OutletErrorDetail) -> JSONValue {
    var fields: [String: JSONValue] = ["shape": .string(detail.shape)]
    switch detail {
    case let .protocol(rule):
        fields["rule"] = .string(rule)
    case let .authorization(capability):
        fields["capability"] = .string(capability)
    case let .fieldViolation(fieldPath, violation):
        fields["field_path"] = .string(fieldPath)
        fields["violation"] = .string(violation)
    case let .executionTimeout(elapsedMs):
        fields["elapsed_ms"] = jsonInteger(elapsedMs)
    case let .executionPanic(panicLocationHash):
        fields["panic_location_hash"] = .array(panicLocationHash.map { jsonInteger(UInt64($0)) })
    case let .economicInsufficient(needed, currency):
        fields["needed"] = jsonInteger(needed)
        fields["currency"] = .string(currency)
    case let .economicAdapter(adapterId):
        fields["adapter_id"] = .string(adapterId)
    case let .transportRateLimit(retryAfterSecs):
        fields["retry_after_secs"] = jsonInteger(UInt64(retryAfterSecs))
    case let .transportRelay(relayUrlKind):
        fields["relay_url_kind"] = .string(relayUrlKind.rawValue)
    case let .governance(action):
        fields["action"] = .string(action)
    }
    return .object(fields)
}

// MARK: - CatalogKey

/// A catalog key: the name an outlet's message catalog stores a template
/// under, and the input of the wire `message` HMAC (spec 05 §5.4.4; Rust
/// `CatalogKey` in `crates/scp-protocol/src/context/outlets/errors.rs`).
///
/// ``init(_:)`` accepts exactly the strings Rust `CatalogKey::try_new`
/// accepts: the regex `^[a-z][a-z0-9-]{0,63}(\.[a-z][a-z0-9-]{0,63})*$`, at
/// most ``maxBytes`` bytes in all.
public nonisolated struct CatalogKey: Sendable, Hashable, CustomStringConvertible {
    /// The byte cap on a whole key (Rust `CATALOG_KEY_MAX_BYTES`).
    public static let maxBytes = 256

    /// The validated key.
    public let raw: String

    /// Validates `raw` and wraps it.
    ///
    /// - Throws: ``CatalogKeyError/malformed(key:)`` when `raw` fails the
    ///   regex or exceeds ``maxBytes`` bytes.
    public init(_ raw: String) throws {
        guard isValidCatalogKey(raw) else {
            throw CatalogKeyError.malformed(key: raw)
        }
        self.raw = raw
    }

    public var description: String {
        raw
    }
}

/// Why ``CatalogKey/init(_:)`` refused a key (Rust `CatalogKeyError`).
public nonisolated enum CatalogKeyError: Error, Sendable, Hashable {
    /// `key` fails the §5.4.4 catalog-key regex or exceeds
    /// ``CatalogKey/maxBytes`` bytes.
    case malformed(key: String)
}

/// Whether `key` matches `^[a-z][a-z0-9-]{0,63}(\.[a-z][a-z0-9-]{0,63})*$`
/// and is at most ``CatalogKey/maxBytes`` bytes long. The loop restates Rust
/// `validate_catalog_key`; §5.4.4 applies the same regex to slugs.
func isValidCatalogKey(_ key: String) -> Bool {
    let bytes = Array(key.utf8)
    guard !bytes.isEmpty, bytes.count <= CatalogKey.maxBytes else {
        return false
    }
    var segmentLength = 0
    for (index, byte) in bytes.enumerated() {
        switch byte {
        case UInt8(ascii: "a") ... UInt8(ascii: "z"):
            segmentLength += 1
        case UInt8(ascii: "0") ... UInt8(ascii: "9"), UInt8(ascii: "-"):
            guard segmentLength > 0 else {
                return false
            }
            segmentLength += 1
        case UInt8(ascii: "."):
            guard segmentLength > 0, index + 1 < bytes.count else {
                return false
            }
            segmentLength = 0
        default:
            return false
        }
        if segmentLength > 64 {
            return false
        }
    }
    return segmentLength > 0
}
