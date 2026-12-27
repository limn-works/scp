import Foundation

// MARK: - Governance names

// Every bridge names a governance outcome, a proposal status, and a rejection
// reason through the exhaustive name functions in
// `crates/scp-ffi/common/src/governance_result.rs`. The three enums below carry
// exactly those names, and each `fromBridge` throws `SCP-GOV-11040` for a name
// it does not carry. `crates/scp-testing/tests/governance_outcome_parity.rs`
// fails when an enum here and its Rust name function list different names, and
// reads each enum body as cases only, so methods live in the extensions below.

/// Result of executing a governance action (ADR-031).
///
/// Each raw value is the name `governance_action_result_name` gives one variant
/// of `scp_core::context::state::GovernanceActionResult`.
///
/// See `.docs/specs/05-contexts.md` section 5.9 and ADR-031.
public enum GovernanceActionResult: String, Sendable {
    case memberAdded = "MemberAdded"
    case memberRemoved = "MemberRemoved"
    case roleChanged = "RoleChanged"
    case outletRegistered = "OutletRegistered"
    case outletRemoved = "OutletRemoved"
    case ceilingModified = "CeilingModified"
    case contextClosed = "ContextClosed"
    case ttlExtended = "TtlExtended"
    case pruningPolicyModified = "PruningPolicyModified"
    case adminTransferred = "AdminTransferred"
    case signerAdded = "SignerAdded"
    case signerRemoved = "SignerRemoved"
    case thresholdModified = "ThresholdModified"
    case childContextCreated = "ChildContextCreated"
    case outletInterfaceEstablished = "OutletInterfaceEstablished"
    case memberReset = "MemberReset"
    case conflictResolved = "ConflictResolved"
    case contextPromoted = "ContextPromoted"
    case memberSuspended = "MemberSuspended"
    case accessRevoked = "AccessRevoked"
    case accessRestored = "AccessRestored"
    case contentKeysRotated = "ContentKeysRotated"
    case governanceReconfigured = "GovernanceReconfigured"
    case subscriberBanned = "SubscriberBanned"
    case subscriberUnbanned = "SubscriberUnbanned"
    case executed = "Executed"
    case migrationProposed = "MigrationProposed"
    case migrationCancelled = "MigrationCancelled"
    case contextTombstoned = "ContextTombstoned"
}

/// Lifecycle status of a governance proposal (ADR-031).
///
/// Each raw value is the name `proposal_status_name` gives one variant of
/// `scp_core::context::governance::ProposalStatus`.
public enum ProposalStatus: String, Sendable {
    case pending = "Pending"
    case approved = "Approved"
    case rejected = "Rejected"
    case expired = "Expired"
    case cancelled = "Cancelled"
    case invalidated = "Invalidated"
}

/// Reason a governance proposal was rejected (ADR-031).
///
/// Each raw value is the name `rejection_reason_name` gives one variant of
/// `scp_core::context::governance::RejectionReason`.
public enum RejectionReason: String, Sendable {
    case adminRejected = "AdminRejected"
    case majorityRejected = "MajorityRejected"
    case unanimityBroken = "UnanimityBroken"
    case approvalImpossible = "ApprovalImpossible"
    case insufficientParticipation = "InsufficientParticipation"
}

/// Error code a governance parser throws for a name this SDK version does not
/// carry. UniFFI's `ScpError` has no governance case, so the parsers throw
/// ``ScpError/Context(msg:code:)`` with this code, as the governance bridge
/// errors do.
public let unknownGovernanceOutcomeCode = "SCP-GOV-11040"

private func unknownGovernanceName<T: CaseIterable & RawRepresentable>(
    _ kind: String, _ raw: String, _: T.Type
) -> ScpError where T.RawValue == String {
    let known = T.allCases.map(\.rawValue).joined(separator: ", ")
    return ScpError.Context(
        msg: "bridge reported \(kind) \"\(raw)\", which this SDK version does not name; "
            + "known names: \(known). Upgrade the SDK to the version of the bridge it calls.",
        code: unknownGovernanceOutcomeCode
    )
}

extension GovernanceActionResult: CaseIterable {}
extension ProposalStatus: CaseIterable {}
extension RejectionReason: CaseIterable {}

public extension GovernanceActionResult {
    /// Parses the outcome name a bridge's governance execute returns.
    ///
    /// - Throws: ``ScpError/Context(msg:code:)`` with code `SCP-GOV-11040`
    ///   when `raw` names no case. The action ran and this SDK cannot say which
    ///   action it was, so it never reports ``executed`` in its place.
    static func fromBridge(_ raw: String) throws -> GovernanceActionResult {
        guard let value = GovernanceActionResult(rawValue: raw) else {
            throw unknownGovernanceName("governance outcome", raw, GovernanceActionResult.self)
        }
        return value
    }
}

public extension ProposalStatus {
    /// Parses a proposal status name a bridge reports.
    ///
    /// - Throws: ``ScpError/Context(msg:code:)`` with code `SCP-GOV-11040`
    ///   when `raw` names no case.
    static func fromBridge(_ raw: String) throws -> ProposalStatus {
        guard let value = ProposalStatus(rawValue: raw) else {
            throw unknownGovernanceName("proposal status", raw, ProposalStatus.self)
        }
        return value
    }
}

public extension RejectionReason {
    /// Parses a rejection reason name a bridge reports.
    ///
    /// - Throws: ``ScpError/Context(msg:code:)`` with code `SCP-GOV-11040`
    ///   when `raw` names no case.
    static func fromBridge(_ raw: String) throws -> RejectionReason {
        guard let value = RejectionReason(rawValue: raw) else {
            throw unknownGovernanceName("rejection reason", raw, RejectionReason.self)
        }
        return value
    }
}

/// Checks every name in a governance proposal response and returns `raw`.
///
/// Propose, approve, reject, and withdraw each return a JSON object
/// `{status, reason?, rejector?}`; propose adds `proposal_id` and
/// `execution_result`, and for a child proposal `child_params` and
/// `match_hash`, which ``checkChildProposalResponse(_:)`` reads. This function parses `status`, the `reason` of a
/// `Rejected` status, and a non-null `execution_result`. An `Invalidated`
/// status carries free-text `reason`, which must be a string.
///
/// - Throws: ``ScpError/Context(msg:code:)`` with code `SCP-GOV-11040` when
///   `raw` is not a JSON object, a required name is missing or is not a
///   string, or a name matches no case of its enum.
public func checkProposalResponse(_ raw: String) throws -> String {
    func unreadable(_ why: String) -> ScpError {
        ScpError.Context(msg: "governance proposal response \(why)", code: unknownGovernanceOutcomeCode)
    }
    guard let data = raw.data(using: .utf8),
          let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    else {
        throw unreadable("is not a JSON object, so this SDK cannot read its status")
    }
    guard let statusRaw = body["status"] as? String else {
        throw unreadable("carries no string status")
    }
    let status = try ProposalStatus.fromBridge(statusRaw)
    if status == .rejected || status == .invalidated {
        guard let reason = body["reason"] as? String else {
            throw unreadable("has status \(statusRaw) and no string reason")
        }
        if status == .rejected {
            _ = try RejectionReason.fromBridge(reason)
        }
    }
    if let executionResult = body["execution_result"], !(executionResult is NSNull) {
        guard let name = executionResult as? String else {
            throw unreadable("carries an execution_result that is neither a string nor null")
        }
        _ = try GovernanceActionResult.fromBridge(name)
    }
    return raw
}

// MARK: - Child context proposals

/// One founding operator of a child context and its role (spec 05 section
/// 5.13.3).
public struct ChildOperator: Sendable, Equatable {
    /// The operator's `scp:` identifier in its 56-byte text form (spec 03
    /// section 3.1).
    public let `operator`: String
    /// The role the operator holds in the child.
    public let role: String

    public init(operator: String, role: String) {
        self.operator = `operator`
        self.role = role
    }
}

/// A child context a parent proposes to create (spec 05 section 5.13.3), the
/// record ``SCP/governanceProposeChild(handle:proposerDid:proposal:)`` takes.
///
/// The core builds the child's `child_params` from these fields and draws the
/// child's `context_metadata_key` itself, as a root creation does, so no field
/// carries a key. Each parent in `parents` takes the one configuration spec 05
/// section 5.12.3.5 admits at creation. Operators may come in any order: the
/// core sorts them by identifier bytes, each with its role, and refuses a
/// repeated identifier.
public struct ChildContextProposal: Sendable {
    /// The child's parameters, as ``SCP/contextCreate(identity:params:)``
    /// takes them.
    public let params: ContextParams
    /// The child's creator, an `scp:` identifier in its 56-byte text form.
    public let creator: String
    /// How many operators must sign for the child.
    public let operatorThreshold: UInt32
    /// The child's founding operators.
    public let operators: [ChildOperator]
    /// The operator that signs the child's first leaf, an `scp:` identifier.
    public let leafOperator: String
    /// The context identifier of every parent, the proposing context among
    /// them.
    public let parents: [String]

    public init(
        params: ContextParams,
        creator: String,
        operatorThreshold: UInt32,
        operators: [ChildOperator],
        leafOperator: String,
        parents: [String]
    ) {
        self.params = params
        self.creator = creator
        self.operatorThreshold = operatorThreshold
        self.operators = operators
        self.leafOperator = leafOperator
        self.parents = parents
    }
}

/// What a child proposal returned: the checked propose response and the
/// `child_params` and `match_hash` it carries.
public struct ChildProposalResponse: Sendable, CustomStringConvertible {
    /// The proposal's identifier, lowercase hexadecimal.
    public let proposalId: String
    /// The child's `child_params`, lowercase hexadecimal. It holds the child's
    /// `context_metadata_key`: hand it only to another parent's proposer,
    /// which passes it to
    /// ``SCP/governanceCoProposeChild(handle:proposerDid:childParams:)``
    /// (spec 05 section 5.13.3 step 1).
    public let childParams: String
    /// The `match_hash` of `childParams`, 64 lowercase hexadecimal characters.
    public let matchHash: String
    /// The bridge's JSON response after ``checkProposalResponse(_:)`` checked
    /// it.
    public let response: String

    /// Names the proposal and its `match_hash`, never the `child_params`
    /// bytes, which hold a key.
    public var description: String {
        "ChildProposalResponse(proposalId: \(proposalId), matchHash: \(matchHash))"
    }
}

/// Whether `value` is non-empty lowercase hexadecimal of whole bytes.
private func isLowerHex(_ value: String) -> Bool {
    !value.isEmpty && value.utf8.count.isMultiple(of: 2)
        && value.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
}

/// Checks a child proposal's response as ``checkProposalResponse(_:)`` does
/// and reads its `proposal_id`, `child_params` and `match_hash`.
///
/// - Throws: ``ScpError/Context(msg:code:)`` with code `SCP-GOV-11040` when
///   ``checkProposalResponse(_:)`` refuses `raw`, or when `proposal_id`,
///   `child_params` or `match_hash` is absent or not lowercase hexadecimal, or
///   `match_hash` is not 32 bytes.
public func checkChildProposalResponse(_ raw: String) throws -> ChildProposalResponse {
    _ = try checkProposalResponse(raw)
    let body = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any] ?? [:]
    func hexMember(_ name: String) throws -> String {
        guard let value = body[name] as? String, isLowerHex(value) else {
            throw ScpError.Context(
                msg: "child proposal response carries no lowercase hexadecimal \(name)",
                code: unknownGovernanceOutcomeCode
            )
        }
        return value
    }
    let proposalId = try hexMember("proposal_id")
    let childParams = try hexMember("child_params")
    let matchHash = try hexMember("match_hash")
    guard matchHash.utf8.count == 64 else {
        throw ScpError.Context(
            msg: "child proposal response carries a match_hash that is not 32 bytes",
            code: unknownGovernanceOutcomeCode
        )
    }
    return ChildProposalResponse(
        proposalId: proposalId, childParams: childParams, matchHash: matchHash, response: raw
    )
}

/// The parameter form of `proposal`, the JSON every bridge's propose reads
/// (`.docs/standards/sdk-common.md` section Child context proposals): the
/// outer members in snake_case and `params` under the member names the
/// TypeScript `ContextParams` declares.
///
/// - Throws: ``ScpError/Validation(msg:code:)`` with code `SCP-CTX-2040` when
///   the form does not serialize.
func encodeChildProposal(_ proposal: ChildContextProposal) throws -> String {
    let form: [String: Any] = [
        "CreateChildContext": [
            "params": contextParamsWire(proposal.params),
            "creator": proposal.creator,
            "operator_threshold": proposal.operatorThreshold,
            "operators": proposal.operators.map { ["operator": $0.operator, "role": $0.role] },
            "leaf_operator": proposal.leafOperator,
            "parents": proposal.parents
        ] as [String: Any]
    ]
    return try jsonText(form)
}

/// The co-parent form of `childParams`, the bytes another parent's proposer
/// handed over (spec 05 section 5.13.3 step 1).
func encodeCoParentChild(_ childParams: String) throws -> String {
    try jsonText(["CreateChildContext": ["child_params": childParams]])
}

private func jsonText(_ object: [String: Any]) throws -> String {
    guard JSONSerialization.isValidJSONObject(object),
          let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
          let text = String(data: data, encoding: .utf8)
    else {
        throw ScpError.Validation(msg: "child proposal input does not serialize to JSON", code: "SCP-CTX-2040")
    }
    return text
}

/// `params` under the member names the TypeScript `ContextParams` declares,
/// each value in the form the bridge's context parameters parse reads. A
/// field whose value means "none" (`ttlSeconds` 0, `minProtocolVersion` 0, a
/// `nil` optional) is omitted, as `bridge_params_to_core` reads it.
func contextParamsWire(_ params: ContextParams) -> [String: Any] {
    var wire: [String: Any] = [
        "mode": params.mode == .broadcast ? "Broadcast" : "Encrypted",
        "ceiling": params.ceiling,
        "ceilingPolicy": params.ceilingPolicy == .governed ? "governed" : "immutable",
        "governance": governanceWire(params.governance),
        "epochRetention": params.epochRetention,
        "outletRegistrationPolicy": outletRegistrationPolicyWire(params.outletRegistrationPolicy),
        "memoryScope": memoryScopeWire(params.memoryScope),
        "promotionPolicy": params.promotable ? "promotable" : "no_promotion",
        "allowAutomaticAccessRevocation": params.allowAutomaticAccessRevocation
    ]
    if params.ttlSeconds > 0 {
        wire["ttlSeconds"] = params.ttlSeconds
    }
    if params.minProtocolVersion != 0 {
        wire["minProtocolVersion"] = [params.minProtocolVersion >> 8, params.minProtocolVersion & 0xFF]
    }
    if let depth = params.maxChainDepth {
        wire["maxChainDepth"] = depth
    }
    if let depth = params.maxNestingDepth {
        wire["maxNestingDepth"] = depth
    }
    if let cap = params.sessionCap {
        wire["sessionCap"] = cap
    }
    if let policy = params.economicPolicy {
        wire["economicPolicy"] = policy
    }
    if let rules = params.consequenceRulesJson {
        wire["consequenceRules"] = rules
    }
    if let requirements = params.capabilityRequirementsJson {
        wire["capabilityRequirements"] = requirements
    }
    if let rotation = params.pseudonymRotation {
        var policy: [String: Any] = ["onMembershipChange": rotation.onMembershipChange]
        if let interval = rotation.intervalSecs {
            policy["intervalSecs"] = interval
        }
        wire["pseudonymRotation"] = policy
    }
    return wire
}

private func memoryScopeWire(_ scope: MemoryScope) -> String {
    switch scope {
    case .ephemeral: "ephemeral"
    case .summary: "summary"
    case .full: "full"
    }
}

private func governanceWire(_ policy: GovernancePolicy) -> [String: Any] {
    switch policy {
    case .singleAdmin:
        ["model": "single_admin"]
    case let .threshold(signers, threshold, votingWindowSecs):
        ["model": "threshold", "signers": signers, "threshold": threshold, "votingWindowSecs": votingWindowSecs]
    case let .majority(votingWindowSecs, minParticipationBps):
        ["model": "majority", "votingWindowSecs": votingWindowSecs, "minParticipationBps": minParticipationBps]
    case let .unanimity(votingWindowSecs):
        ["model": "unanimity", "votingWindowSecs": votingWindowSecs]
    }
}

/// The policy's wire form `{"rules": [...]}` (spec 05 section 5.4), as the
/// UniFFI bridge's `OutletRegistrationPolicy::to_wire` writes it.
func outletRegistrationPolicyWire(_ policy: OutletRegistrationPolicy) -> [String: Any] {
    ["rules": policy.rules.map(outletRegistrationRuleWire)]
}

private func outletRegistrationRuleWire(_ rule: OutletRegistrationRule) -> [String: Any] {
    let readsAny = rule.readsAny.reduce(UInt8(0)) { bits, area in
        switch area {
        case .messages: bits | 0x01
        case .eventLog: bits | 0x02
        case .membership: bits | 0x04
        case .outletRegistry: bits | 0x08
        }
    }
    let requires: Any = switch rule.requires {
    case .vote: "Vote"
    case let .role(roles): ["Role": roles]
    }
    var priceAbove: Any = NSNull()
    if let floor = rule.priceAbove {
        priceAbove = ["currency": floor.currency, "amount": String(floor.amount)] as [String: Any]
    }
    var operatorNotIn: Any = NSNull()
    if let operators = rule.operatorNotIn {
        operatorNotIn = operators
    }
    return [
        "changes": rule.changes.map(outletChangeName),
        "updated_fields": rule.updatedFields.map(outletFieldName),
        "kinds": rule.kinds.map { $0 == .action ? "Action" : "Query" },
        "reads_any": readsAny,
        "capabilities_any": rule.capabilitiesAny,
        "price_above": priceAbove,
        "payee_differs": rule.payeeDiffers,
        "dynamic_price": rule.dynamicPrice,
        "operator_not_in": operatorNotIn,
        "requires": requires
    ]
}

private func outletChangeName(_ change: OutletChange) -> String {
    switch change {
    case .add: "Add"
    case .update: "Update"
    case .remove: "Remove"
    }
}

/// The Rust variant name of `field`, the name the UniFFI bridge's `to_wire`
/// writes (`format!("{f:?}")`): UniFFI names each Swift case by lowering the
/// first letter of its Rust variant, so raising it gives the variant back.
func outletFieldName(_ field: OutletField) -> String {
    let caseName = String(describing: field)
    return caseName.prefix(1).uppercased() + caseName.dropFirst()
}

// MARK: - MemberRole

/// Role assigned to a member within a context (spec section 5.5).
///
/// The six cases before ``custom(name:)`` carry the six names
/// `RESERVED_ROLE_NAMES` in `crates/scp-protocol/src/context/roles.rs`
/// reserves, each case named exactly as the bridge reports it. No custom role
/// may take any of those names, so a member holding one holds the
/// protocol-defined role of that name.
public enum MemberRole: Sendable, Hashable {
    /// Context administrator with full governance capabilities.
    case admin
    /// Moderator with messaging, moderation, and governance proposal capabilities.
    case moderator
    /// Regular participant with standard capabilities.
    case member
    /// Read-only observer with no write capabilities.
    case observer
    /// Broadcast author: writes messages and holds the outlet capabilities.
    case author
    /// Broadcast subscriber: the role a broadcast subscribe assigns; reads only.
    case subscriber
    /// A role a context's governance defined, carrying the name governance gave it.
    case custom(name: String)
}

extension MemberRole {
    /// Parses a bridge-layer role name into a ``MemberRole``.
    ///
    /// Every bridge reports `RoleAssignment.role_name`, which stores a built-in
    /// role in lowercase (`"author"`) and a custom role under the name
    /// governance gave it. Matching is exact.
    ///
    /// - Throws: ``ScpError/Context(msg:code:)`` with code `SCP-GOV-11040`
    ///   when `raw` is neither a built-in role name nor a name
    ///   `validate_role_name` admits for a custom role.
    public static func fromBridge(_ raw: String) throws -> MemberRole {
        switch raw {
        case "admin": return .admin
        case "moderator": return .moderator
        case "member": return .member
        case "observer": return .observer
        case "author": return .author
        case "subscriber": return .subscriber
        default:
            guard isCustomRoleName(raw) else {
                throw ScpError.Context(
                    msg: "bridge reported role name \(raw.debugDescription), which is neither "
                        + "a built-in nor a valid custom role name",
                    code: unknownGovernanceOutcomeCode
                )
            }
            return .custom(name: raw)
        }
    }

    /// Whether `validate_role_name` in `crates/scp-protocol/src/context/roles.rs`
    /// admits `name`: 1 to 64 bytes of lowercase ASCII letters, digits, hyphens,
    /// and underscores, neither starting nor ending with a hyphen or underscore.
    private static func isCustomRoleName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard (1 ... 64).contains(bytes.count) else { return false }
        let edge = { (byte: UInt8) in (byte >= 0x61 && byte <= 0x7A) || (byte >= 0x30 && byte <= 0x39) }
        let inner = { (byte: UInt8) in edge(byte) || byte == 0x2D || byte == 0x5F }
        guard let first = bytes.first, let last = bytes.last, edge(first), edge(last) else {
            return false
        }
        return bytes.allSatisfy(inner)
    }
}

// Phase 4 PR 4 (ADR-048 demolition, #1549): the bridge-closure namespaces
// `ContextLifecycleBridge`, `GovernanceBridge`, `MembershipBridge`, and
// `BroadcastBridge` — whose defaults called `Scp.defaultInstance()` — have
// been deleted. Every governance, membership, lifecycle, and broadcast
// operation dispatches through the ``SCP`` instance stored on the owning
// ``Context`` actor (see ``Context/scp``). This matches the Kotlin SDK
// shape and removes the implicit process-wide façade that ADR-048 demolishes.

// MARK: - Client-side Validation (SCP-297, spec §18.11.9)

/// Maximum content path length in bytes.
private let maxContentPathBytes = 1024

/// Maximum deploy ID length in bytes.
private let maxDeployIdBytes = 128

/// Throws ``ScpError/Validation`` with code `SCP-VALID-7010`.
private func contentPathError(_ message: String) -> ScpError {
    ScpError.Validation(msg: message, code: "SCP-VALID-7010")
}

/// Rejects forbidden single-character patterns in a content path.
private func rejectForbiddenPathChars(_ path: String) throws {
    let forbidden: [(Character, String)] = [
        ("\\", "ContentPath must not contain backslashes"),
        ("%", "ContentPath must not contain percent-encoded bytes"),
        ("?", "ContentPath must not contain query strings ('?')"),
        ("#", "ContentPath must not contain fragments ('#')"),
        ("\0", "ContentPath must not contain null bytes")
    ]
    for (char, msg) in forbidden where path.contains(char) {
        throw contentPathError(msg)
    }
}

/// Returns true for Unicode formatting/invisible characters.
/// Mirrors the Rust `is_unicode_formatting` helper.
private func isUnicodeFormatting(_ codePoint: UInt32) -> Bool {
    switch codePoint {
    case 0x00A0, // NBSP
         0x1680, // Ogham space mark
         0x2000 ... 0x200F, // Typographic spaces (2000-200A) + ZWSP..RLM (200B-200F)
         0x2028 ... 0x2029, // Line/paragraph separators
         0x202A ... 0x202F, // Bidi embedding controls + narrow no-break space
         0x205F, // Medium mathematical space
         0x2060 ... 0x206F, // Word joiner, invisible operators
         0x3000, // Ideographic space
         0xFEFF, // BOM / ZWNBSP
         0xFFFE ... 0xFFFF: // Non-characters
        return true
    default:
        return false
    }
}

/// Returns true if the character is a valid RFC 7230 tchar (minus '%').
private func isMimeTchar(_ scalar: Unicode.Scalar) -> Bool {
    let codePoint = scalar.value
    // ASCII alphanumeric
    if (codePoint >= 0x30 && codePoint <= 0x39) || (codePoint >= 0x41 && codePoint <= 0x5A) || (codePoint >= 0x61 && codePoint <= 0x7A) {
        return true
    }
    // !#$&'*+-.^_`|~
    switch scalar {
    case "!", "#", "$", "&", "'", "*", "+", "-", ".", "^", "_", "`", "|", "~":
        return true
    default:
        return false
    }
}

/// Rejects control characters (U+0000-U+001F, U+007F, U+0080-U+009F) in a content path.
private func rejectPathControlChars(_ path: String) throws {
    for scalar in path.unicodeScalars {
        let codePoint = scalar.value
        // C0 controls, DEL, and C1 controls
        if codePoint <= 0x1F || codePoint == 0x7F || (codePoint >= 0x80 && codePoint <= 0x9F) {
            throw contentPathError(
                "ContentPath must not contain control character U+\(String(format: "%04X", codePoint))"
            )
        }
    }
}

/// Rejects non-ASCII whitespace, bidi, and formatting characters in a content path.
private func rejectPathUnicodeFormatting(_ path: String) throws {
    for scalar in path.unicodeScalars {
        let codePoint = scalar.value
        if codePoint > 0x7F, isUnicodeFormatting(codePoint) {
            throw contentPathError(
                "ContentPath must not contain non-ASCII whitespace/formatting U+\(String(format: "%04X", codePoint))"
            )
        }
    }
}

/// Validates a content path before FFI crossing (SCP-297).
///
/// Mirrors the Rust `ContentPath::new` validation from
/// `crates/scp-core/src/context/broadcast_content.rs`.
///
/// - Parameter path: The content path to validate.
/// - Throws: ``ScpError/Validation(msg:code:)`` if the path is invalid.
func validateContentPath(_ rawPath: String) throws {
    // NFC-normalize before validation (Fix 3)
    let path = rawPath.precomposedStringWithCanonicalMapping
    guard path.hasPrefix("/") else { throw contentPathError("ContentPath must start with '/'") }
    guard path.utf8.count <= maxContentPathBytes else {
        throw contentPathError("ContentPath exceeds \(maxContentPathBytes) bytes")
    }
    try rejectForbiddenPathChars(path)
    try rejectPathControlChars(path)
    try rejectPathUnicodeFormatting(path)
    if path.contains("//") {
        throw contentPathError("ContentPath must not contain '//'")
    }
    if path.count > 1, path.hasSuffix("/") {
        throw contentPathError("ContentPath must not have trailing slash (except root '/')")
    }
    for segment in path.split(separator: "/", omittingEmptySubsequences: false).dropFirst() {
        if segment == "." {
            throw contentPathError("ContentPath must not contain '.' segments")
        }
        if segment == ".." {
            throw contentPathError("ContentPath must not contain '..' segments (directory traversal)")
        }
    }
}

/// Validates a MIME type before FFI crossing (SCP-297).
///
/// Mirrors the Rust `MimeType::new` validation from
/// `crates/scp-core/src/context/broadcast_content.rs`.
///
/// - Parameter contentType: The MIME type to validate.
/// - Throws: ``ScpError/Validation(msg:code:)`` if the MIME type is invalid.
func validateMimeType(_ contentType: String) throws {
    guard !contentType.isEmpty else {
        throw ScpError.Validation(msg: "MimeType must not be empty", code: "SCP-VALID-7011")
    }
    for scalar in contentType.unicodeScalars {
        let codePoint = scalar.value
        // C0 controls, DEL, and C1 controls
        if codePoint <= 0x1F || codePoint == 0x7F || (codePoint >= 0x80 && codePoint <= 0x9F) {
            throw ScpError.Validation(
                msg: "MimeType must not contain control character U+\(String(format: "%04X", codePoint))",
                code: "SCP-VALID-7011"
            )
        }
    }
    if contentType.contains(";") {
        throw ScpError.Validation(
            msg: "MimeType must not contain parameters (';' not allowed)",
            code: "SCP-VALID-7011"
        )
    }
    let slashCount = contentType.filter { $0 == "/" }.count
    guard slashCount == 1 else {
        throw ScpError.Validation(
            msg: "MimeType must be 'type/subtype' (exactly one '/')",
            code: "SCP-VALID-7011"
        )
    }
    let parts = contentType.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
    if parts.count != 2 || parts[0].isEmpty || parts[1].isEmpty {
        throw ScpError.Validation(
            msg: "MimeType type and subtype must both be non-empty",
            code: "SCP-VALID-7011"
        )
    }
    // RFC 7230 §3.2.6 tchar validation
    if !parts[0].unicodeScalars.allSatisfy({ isMimeTchar($0) }) {
        throw ScpError.Validation(
            msg: "MimeType type part contains invalid characters",
            code: "SCP-VALID-7011"
        )
    }
    if !parts[1].unicodeScalars.allSatisfy({ isMimeTchar($0) }) {
        throw ScpError.Validation(
            msg: "MimeType subtype part contains invalid characters",
            code: "SCP-VALID-7011"
        )
    }
}

/// Validates a deploy ID before FFI crossing (SCP-297).
///
/// Mirrors the Rust `validate_deploy_id` from
/// `crates/scp-core/src/context/broadcast_content.rs`.
///
/// - Parameter deployId: The deploy ID to validate.
/// - Throws: ``ScpError/Validation(msg:code:)`` if the deploy ID is invalid.
func validateDeployId(_ deployId: String) throws {
    guard !deployId.isEmpty else {
        throw ScpError.Validation(msg: "deploy_id must not be empty", code: "SCP-VALID-7012")
    }
    guard deployId.utf8.count <= maxDeployIdBytes else {
        throw ScpError.Validation(
            msg: "deploy_id exceeds \(maxDeployIdBytes) bytes",
            code: "SCP-VALID-7012"
        )
    }
    let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_"))
    guard deployId.unicodeScalars.allSatisfy({ $0.isASCII && allowed.contains($0) }) else {
        throw ScpError.Validation(
            msg: "deploy_id must be ASCII alphanumeric, '-', or '_'",
            code: "SCP-VALID-7012"
        )
    }
}

// MARK: - Context Governance Extensions

public extension Context {
    /// Executes a previously-approved governance proposal BY ID.
    ///
    /// Delegates to the UniFFI ``governanceExecute`` bridge function. The
    /// runtime resolves the authoritative proposal from the context actor's own
    /// quorum-validated governance engine using `proposalIdHex`; the caller
    /// supplies no proposal, action, status, or identity. An untracked /
    /// unapproved id is rejected, so a caller cannot fabricate an approved
    /// proposal. The executor and consequence subject are resolved from the
    /// tracked proposal's proposer.
    ///
    /// - Parameters:
    ///   - proposalIdHex: Hex-encoded id of the approved, tracked proposal.
    /// - Returns: The ``GovernanceActionResult`` naming which action ran.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not
    ///   active, governance execution fails, or the bridge reports an outcome
    ///   this SDK version does not name (code `SCP-GOV-11040`).
    func executeGovernanceAction(
        proposalIdHex: String
    ) async throws -> GovernanceActionResult {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Context is not active",
                code: "SCP-CTX-2001"
            )
        }

        return try await scp.governanceExecute(
            handle: handle,
            proposalIdHex: proposalIdHex
        )
    }
}

// MARK: - Context Governance Proposal Lifecycle Extensions (#621)

public extension Context {
    /// Proposes a governance action for voting.
    ///
    /// For `SingleAdmin` contexts, the proposal is auto-approved and executed
    /// immediately. For multi-admin models (Threshold, Majority, Unanimity),
    /// the proposal enters `Pending` status and must accumulate votes.
    ///
    /// A child context is proposed through
    /// ``SCP/governanceProposeChild(handle:proposerDid:proposal:)`` or, by
    /// another parent,
    /// ``SCP/governanceCoProposeChild(handle:proposerDid:childParams:)``.
    ///
    /// - Parameters:
    ///   - actionJson: JSON-serialized ``GovernanceAction`` other than a child
    ///     context's creation; the bridge refuses a `CreateChildContext` with
    ///     a bare `match_hash` with `SCP-CTX-2040`.
    ///   - proposerDid: DID of the proposer.
    /// - Returns: JSON string with `proposal_id`, `status`, and `execution_result`.
    /// - Throws: ``ScpError/Context(msg:code:)`` with `SCP-CTX-2001` if the
    ///   context is not active, or the bridge's error if the proposal fails.
    func proposeGovernanceAction(
        actionJson: String,
        proposerDid: String
    ) async throws -> String {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Context is not active",
                code: "SCP-CTX-2001"
            )
        }

        return try await scp.governancePropose(
            handle: handle, proposerDid: proposerDid, actionJson: actionJson
        )
    }

    /// Casts an approval vote on a pending governance proposal.
    ///
    /// If the vote pushes the proposal past quorum, the action is auto-executed.
    ///
    /// - Parameters:
    ///   - proposalIdHex: Hex-encoded 32-byte proposal ID.
    ///   - voterDid: DID of the voter.
    ///   - approveFn: Bridge function override for testing.
    /// - Returns: JSON string with `status`.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the vote fails.
    func approveGovernanceProposal(
        proposalIdHex: String,
        voterDid: String
    ) async throws -> String {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Context is not active",
                code: "SCP-CTX-2042"
            )
        }

        return try await scp.governanceApprove(
            handle: handle, voterDid: voterDid, proposalIdHex: proposalIdHex
        )
    }

    /// Casts a rejection vote on a pending governance proposal.
    ///
    /// - Parameters:
    ///   - proposalIdHex: Hex-encoded 32-byte proposal ID.
    ///   - voterDid: DID of the voter.
    ///   - rejectFn: Bridge function override for testing.
    /// - Returns: JSON string with `status`.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the vote fails.
    func rejectGovernanceProposal(
        proposalIdHex: String,
        voterDid: String
    ) async throws -> String {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Context is not active",
                code: "SCP-CTX-2043"
            )
        }

        return try await scp.governanceReject(
            handle: handle, voterDid: voterDid, proposalIdHex: proposalIdHex
        )
    }

    /// Withdraws a previously cast vote on a pending governance proposal.
    ///
    /// - Parameters:
    ///   - proposalIdHex: Hex-encoded 32-byte proposal ID.
    ///   - voterDid: DID of the voter.
    ///   - withdrawFn: Bridge function override for testing.
    /// - Returns: JSON string with `status`.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the withdrawal fails.
    func withdrawGovernanceVote(
        proposalIdHex: String,
        voterDid: String
    ) async throws -> String {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Context is not active",
                code: "SCP-CTX-2044"
            )
        }

        return try await scp.governanceWithdraw(
            handle: handle, voterDid: voterDid, proposalIdHex: proposalIdHex
        )
    }

    /// Retrieves a governance proposal by hex-encoded ID.
    ///
    /// - Parameters:
    ///   - proposalIdHex: Hex-encoded 32-byte proposal ID.
    ///   - getProposalFn: Bridge function override for testing.
    /// - Returns: JSON string with proposal details.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the proposal is not found.
    func getGovernanceProposal(
        proposalIdHex: String
    ) async throws -> String {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Context is not active",
                code: "SCP-CTX-2045"
            )
        }

        return try await scp.governanceGetProposal(handle: handle, proposalIdHex: proposalIdHex)
    }

    /// Lists all governance proposals for this context.
    ///
    /// - Parameter listProposalsFn: Bridge function override for testing.
    /// - Returns: JSON array of proposals.
    /// - Throws: ``ScpError/Context(msg:code:)`` if listing fails.
    func listGovernanceProposals() async throws -> String {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Context is not active",
                code: "SCP-CTX-2046"
            )
        }

        return try await scp.governanceListProposals(handle: handle)
    }
}

// MARK: - Context Membership Extensions

public extension Context {
    /// Returns the number of members in this context.
    ///
    /// - Parameter memberCountFn: Bridge function override for testing.
    /// - Returns: The member count, or `nil` if the context is not registered.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not active.
    func memberCount() async throws -> UInt64? {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        return await scp.contextMemberCount(handle: handle)
    }

    /// Checks whether a DID is a member of this context.
    ///
    /// - Parameters:
    ///   - did: The DID to check.
    ///   - isMemberFn: Bridge function override for testing.
    /// - Returns: `true` if the DID is a member.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not active.
    func isMember(
        did: String
    ) async throws -> Bool {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        return await scp.contextIsMember(handle: handle, did: did)
    }

    /// Returns all member DIDs in this context.
    ///
    /// - Parameter memberDidsFn: Bridge function override for testing.
    /// - Returns: An array of DID strings.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not active.
    func memberDids() async throws -> [String] {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        return await scp.contextMemberDids(handle: handle)
    }

    /// Returns the role of a member in this context.
    ///
    /// - Parameters:
    ///   - did: The DID of the member.
    ///   - memberRoleFn: Bridge function override for testing.
    /// - Returns: A ``MemberRole``, or `nil` if the member is not found.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not active.
    func memberRole(
        did: String
    ) async throws -> MemberRole? {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        guard let raw = await scp.contextMemberRole(handle: handle, did: did) else {
            return nil
        }
        return try MemberRole.fromBridge(raw)
    }
}

// MARK: - Context Broadcast Extensions

public extension Context {
    /// Subscribes a DID to this broadcast context.
    ///
    /// - Parameters:
    ///   - subscriberDid: The DID subscribing to broadcasts.
    ///   - messagesReadUcanJwt: For a GATED broadcast context, the `messages:read`
    ///     UCAN JWT issued to `subscriberDid` by the context admin/creator (spec
    ///     §5.14.4). Unused for an OPEN context.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not
    ///   active or not a broadcast context.
    func broadcastSubscribe(
        subscriberDid: String,
        messagesReadUcanJwt: String? = nil
    ) async throws {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        try await scp.broadcastSubscribe(
            handle: handle,
            subscriberDid: subscriberDid,
            messagesReadUcanJwt: messagesReadUcanJwt
        )
    }

    /// Unsubscribes a DID from this broadcast context.
    ///
    /// - Parameters:
    ///   - subscriberDid: The DID to unsubscribe.
    ///   - rotateKeys: When `true`, all authors rotate their broadcast keys.
    ///   - unsubscribeFn: Bridge function override for testing.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not
    ///   active or not a broadcast context.
    func broadcastUnsubscribe(
        subscriberDid: String,
        rotateKeys: Bool = false
    ) async throws {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        try await scp.broadcastUnsubscribe(
            handle: handle, subscriberDid: subscriberDid, rotateKeys: rotateKeys
        )
    }

    /// Publishes a message to this broadcast context.
    ///
    /// - Parameters:
    ///   - identity: The identity of the author publishing the message.
    ///   - payload: The raw message payload.
    ///   - publishFn: Bridge function override for testing.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not
    ///   active or not a broadcast context.
    func broadcastPublish(
        identity: Identity,
        payload: Data
    ) async throws {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        try await scp.broadcastPublish(handle: handle, identity: identity, payload: payload)
    }

    /// Blocks a subscriber's read access in this broadcast context.
    ///
    /// - Parameters:
    ///   - subscriberDid: The DID of the subscriber to block.
    ///   - blockerDid: The DID of the blocker.
    ///   - blockSubscriberFn: Bridge function override for testing.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the operation fails.
    func broadcastBlockSubscriber(
        subscriberDid: String,
        blockerDid: String
    ) async throws {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        try await scp.broadcastBlockSubscriber(
            handle: handle, subscriberDid: subscriberDid, blockerDid: blockerDid
        )
    }

    /// Unblocks a previously blocked subscriber in this broadcast context (§9.16.8).
    ///
    /// Forward-only restoration: the unblocked subscriber can request the
    /// current key on next pull but cannot decrypt content from the block period.
    ///
    /// - Parameters:
    ///   - subscriberDid: The DID of the subscriber to unblock.
    ///   - unblockerDid: The DID of the author performing the unblock.
    ///   - unblockSubscriberFn: Bridge function override for testing.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the operation fails.
    func broadcastUnblockSubscriber(
        subscriberDid: String,
        unblockerDid: String
    ) async throws {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        try await scp.broadcastUnblockSubscriber(
            handle: handle, subscriberDid: subscriberDid, unblockerDid: unblockerDid
        )
    }

    /// Handles a broadcast key request from a subscriber.
    ///
    /// Seals the author's current broadcast key to the requester's
    /// ``wrappingPubkey``, a 65-byte uncompressed DHKEM(P-256) point (HPKE,
    /// §5.14.2, §9.5). Returns the JSON of a sealed
    /// broadcast key on grant, or `nil` on deny (§5.14.8 — a denied requester
    /// receives no key material). The subscriber opens the returned JSON with
    /// ``broadcastOpenKey(sealedJson:wrappingSecret:)``.
    ///
    /// - Parameters:
    ///   - authorDid: The DID of the author handling the request.
    ///   - requesterDid: The DID of the requester.
    ///   - wrappingPubkey: The requester's 65-byte uncompressed DHKEM(P-256)
    ///     public key.
    /// - Returns: The sealed-broadcast-key JSON on grant, or `nil` on deny.
    /// - Throws: ``ScpError/Validation(msg:code:)`` with `SCP-VALID-7007` if
    ///   `wrappingPubkey` is not a 65-byte uncompressed P-256 point, or
    ///   ``ScpError/Context(msg:code:)`` if the context is not active or the
    ///   operation fails.
    func broadcastHandleKeyRequest(
        authorDid: String,
        requesterDid: String,
        wrappingPubkey: Data
    ) async throws -> String? {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        return try await scp.broadcastHandleKeyRequest(
            handle: handle, authorDid: authorDid, requesterDid: requesterDid, wrappingPubkey: wrappingPubkey
        )
    }

    /// Opens an HPKE-sealed broadcast key (§5.14.2).
    ///
    /// Pure crypto: opens the sealed key returned by
    /// ``broadcastHandleKeyRequest(authorDid:requesterDid:wrappingPubkey:)`` on
    /// grant, using the subscriber's 32-byte DHKEM(P-256) ``wrappingSecret``
    /// scalar, and
    /// returns the raw 32-byte AES-256 broadcast key.
    ///
    /// - Parameters:
    ///   - sealedJson: The sealed-broadcast-key JSON from a granted request.
    ///   - wrappingSecret: The subscriber's 32-byte DHKEM(P-256) scalar.
    /// - Returns: The raw 32-byte AES-256 broadcast key.
    /// - Throws: ``ScpError/Validation(msg:code:)`` with `SCP-VALID-7002` if
    ///   `sealedJson` is malformed or `SCP-VALID-7007` if `wrappingSecret` is
    ///   not 32 bytes, or ``ScpError/Context(msg:code:)`` with `SCP-CTX-2023`
    ///   if the HPKE open fails.
    func broadcastOpenKey(sealedJson: String, wrappingSecret: Data) throws -> Data {
        try scp.broadcastOpenKey(sealedJson: sealedJson, wrappingSecret: wrappingSecret)
    }

    /// Returns the number of broadcast subscribers for this context.
    ///
    /// - Parameter subscriberCountFn: Bridge function override for testing.
    /// - Returns: The subscriber count, or `nil` if not a broadcast context.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not active.
    func broadcastSubscriberCount() async throws -> UInt64? {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        return await scp.broadcastSubscriberCount(handle: handle)
    }

    /// Checks whether a DID is a broadcast subscriber.
    ///
    /// - Parameters:
    ///   - did: The DID to check.
    ///   - isSubscriberFn: Bridge function override for testing.
    /// - Returns: `true` if the DID is a subscriber.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not active.
    func broadcastIsSubscriber(
        did: String
    ) async throws -> Bool {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        return await scp.broadcastIsSubscriber(handle: handle, did: did)
    }

    /// Returns the broadcast admission policy for this context.
    ///
    /// - Parameter admissionFn: Bridge function override for testing.
    /// - Returns: The policy (`"Open"` or `"Gated"`), or `nil` if not broadcast.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not active.
    func broadcastAdmission() async throws -> String? {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        return await scp.broadcastAdmission(handle: handle)
    }

    /// Publishes a single asset to this broadcast context as structured content (SCP-290).
    ///
    /// Constructs a `BroadcastContent` from the asset entry, computes an `ETag`,
    /// and publishes via the broadcast content delivery layer.
    ///
    /// - Parameters:
    ///   - asset: The asset to publish (path, content type, body).
    ///   - identity: The identity of the author publishing the asset.
    ///     Defaults to the context creator's identity (SCP-294b).
    ///   - deployId: Optional deploy ID to group assets into atomic deploys.
    ///   - publishAssetFn: Bridge function override for testing.
    /// - Returns: A ``PublishResult`` with `blobId` and `etag`.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not
    ///   active or publishing fails.
    func broadcastPublishAsset(
        asset: AssetEntry,
        identity: Identity? = nil,
        deployId: String? = nil
    ) async throws -> PublishResult {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        // SCP-297: Client-side validation before FFI crossing.
        try validateContentPath(asset.path)
        try validateMimeType(asset.contentType)
        if let id = deployId {
            try validateDeployId(id)
        }

        let resolvedIdentity = identity ?? self.identity
        return try await scp.broadcastPublishAsset(
            handle: handle, identity: resolvedIdentity, asset: asset, deployId: deployId
        )
    }

    /// Publishes multiple assets to this broadcast context as structured content (SCP-290).
    ///
    /// All assets are published with the same deploy ID (auto-generated if not
    /// provided). Returns a list of ``PublishResult`` values.
    ///
    /// - Parameters:
    ///   - assets: The assets to publish.
    ///   - identity: The identity of the author publishing the assets.
    ///     Defaults to the context creator's identity (SCP-294b).
    ///   - deployId: Optional deploy ID to group assets into atomic deploys.
    ///   - publishAssetsFn: Bridge function override for testing.
    /// - Returns: An array of ``PublishResult`` values, one per asset.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not
    ///   active or publishing fails. ``ScpError/Validation(msg:code:)``
    ///   if path, contentType, or deployId is invalid (SCP-297).
    func broadcastPublishAssets(
        assets: [AssetEntry],
        identity: Identity? = nil,
        deployId: String? = nil
    ) async throws -> BatchPublishResult {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        // SCP-297: Client-side validation before FFI crossing.
        for asset in assets {
            try validateContentPath(asset.path)
            try validateMimeType(asset.contentType)
        }
        if let id = deployId {
            try validateDeployId(id)
        }

        let resolvedIdentity = identity ?? self.identity
        return try await scp.broadcastPublishAssets(
            handle: handle, identity: resolvedIdentity, assets: assets, deployId: deployId
        )
    }
}

// MARK: - Context Lifecycle Extensions

public extension Context {
    /// Drains all pending events from this context.
    ///
    /// Returns event descriptions as strings. The events are consumed (removed
    /// from the internal queue) by this call.
    ///
    /// - Parameter drainEventsFn: Bridge function override for testing.
    /// - Returns: An array of event description strings.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not active.
    func drainEvents() async throws -> [String] {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        return await scp.contextDrainEvents(handle: handle)
    }

    /// Handles TTL expiry for this context.
    ///
    /// Transitions the context from active to expired, destroying keys per
    /// the context's memory scope policy.
    ///
    /// - Parameter handleTtlExpiryFn: Bridge function override for testing.
    /// - Throws: ``ScpError/Context(msg:code:)`` if the context is not active.
    func handleTtlExpiry() async throws {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        try await scp.contextHandleTtlExpiry(handle: handle)
        state = .expired
    }

    /// Exports this context's full state as serialized bytes.
    ///
    /// Returns the serialized bytes of a `StoredValue<ContextExport>` envelope
    /// (spec section 17.5), suitable for backup, migration, or transfer to
    /// another node.
    ///
    /// - Parameter exportFn: Bridge function override for testing.
    /// - Returns: The serialized context state as `Data`.
    /// - Throws: ``ScpError/Context(msg:code:)`` if export fails.
    func exportContext() async throws -> Data {
        guard state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }

        return try await scp.contextExport(handle: handle)
    }
}

// MARK: - Context Import (free function)

// MARK: - Local DID Management

// MARK: - Ceiling Modification, Close, Checkpoint (#559)

public extension Context {
    /// Finalizes the cooperative close flow for a context in ``Closing`` state.
    ///
    /// - Parameters:
    ///   - finalizeFn: Bridge function override for testing.
    /// - Throws: ``ScpError/Context(msg:code:)`` if not in Closing state.
    func finalizeClose() async throws {
        try await scp.finalizeClose(handle: handle)
    }

    /// Creates a governance checkpoint (ADR-031 section 9).
    ///
    /// - Parameters:
    ///   - checkpointSeq: Sequence number in the event log.
    ///   - merkleRootHex: Hex-encoded 32-byte Merkle root.
    ///   - eventCount: Number of events included.
    ///   - lastEventHashHex: Hex-encoded 32-byte hash.
    ///   - stateSnapshotHashHex: Hex-encoded 32-byte hash.
    ///   - creatorDid: DID of the creator.
    ///   - creatorSignatureHex: Hex-encoded Ed25519 signature.
    ///   - createFn: Bridge function override for testing.
    /// - Returns: JSON string with the ``ContextCheckpoint`` object.
    /// - Throws: ``ScpError/Context(msg:code:)`` if creation fails.
    func createGovernanceCheckpoint(
        checkpointSeq: UInt64,
        merkleRootHex: String,
        eventCount: UInt64,
        lastEventHashHex: String,
        stateSnapshotHashHex: String,
        creatorDid: String,
        creatorSignatureHex: String
    ) async throws -> String {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Context is not active",
                code: "SCP-CTX-2062"
            )
        }
        return try await scp.createGovernanceCheckpoint(
            handle: handle,
            checkpointSeq: checkpointSeq,
            merkleRootHex: merkleRootHex,
            eventCount: eventCount,
            lastEventHashHex: lastEventHashHex,
            stateSnapshotHashHex: stateSnapshotHashHex,
            creatorDid: creatorDid,
            creatorSignatureHex: creatorSignatureHex
        )
    }

    /// Adds a cosignature to an existing governance checkpoint (ADR-031 section 9).
    ///
    /// - Parameters:
    ///   - checkpointJson: JSON-serialized checkpoint.
    ///   - signerDid: DID of the cosigner.
    ///   - signatureHex: Hex-encoded Ed25519 signature.
    ///   - addFn: Bridge function override for testing.
    /// - Returns: JSON string with `attestation_status` and updated `checkpoint`.
    /// - Throws: ``ScpError/Context(msg:code:)`` if cosignature fails.
    func addCheckpointCosignature(
        checkpointJson: String,
        signerDid: String,
        signatureHex: String
    ) async throws -> String {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Context is not active",
                code: "SCP-CTX-2063"
            )
        }
        return try await scp.addCheckpointCosignature(
            handle: handle,
            checkpointJson: checkpointJson,
            signerDid: signerDid,
            signatureHex: signatureHex
        )
    }
}

// MARK: - Participation Requirements (Bridge)

// MARK: - SiteConfig (spec §18.11.12)

/// Node-local site configuration for broadcast projection (spec section 18.11.12).
///
/// Passed to `enableSiteProjection` to configure path-based HTTP serving of
/// broadcast content. NOT part of governance -- deployment concern only.
///
/// Mirrors `scp_node::projection::SiteConfig`.
///
/// ## Provenance
///
/// - Spec section 18.11.12 (Site Projection Configuration)
public struct SiteConfig: Sendable, Equatable {
    /// Virtual host hostname (e.g., `"mysite.example.com"`). RFC 1123 validated.
    public let hostname: String

    /// Default path for directory requests (default: `"/index.html"`).
    public let indexPath: String

    /// Maximum assets per deploy (default: 10,000).
    public let maxAssetsPerDeploy: Int

    /// Maximum total deploy size in bytes (default: 536,870,912 = 512 MiB).
    public let maxDeploySizeBytes: Int64

    /// Number of deploys to retain (default: 2, max 8).
    public let deployRetentionCount: Int

    /// Optional CSP override. Validated: no `unsafe-eval`, `unsafe-inline`,
    /// `unsafe-hashes`, bare `*`, `data:`, `blob:`.
    public let cspOverride: String?

    /// Creates a `SiteConfig` with the given hostname and optional overrides.
    ///
    /// - Parameters:
    ///   - hostname: Virtual host hostname. Must be a valid RFC 1123 DNS name.
    ///   - indexPath: Default path for directory requests.
    ///   - maxAssetsPerDeploy: Maximum assets per deploy.
    ///   - maxDeploySizeBytes: Maximum total deploy size in bytes.
    ///   - deployRetentionCount: Number of deploys to retain (1-8).
    ///   - cspOverride: Optional CSP override string.
    /// - Throws: ``ScpError/Validation(msg:code:)`` if any parameter is invalid.
    public init(
        hostname: String,
        indexPath: String = "/index.html",
        maxAssetsPerDeploy: Int = 10000,
        maxDeploySizeBytes: Int64 = 536_870_912,
        deployRetentionCount: Int = 2,
        cspOverride: String? = nil
    ) throws {
        try SiteConfig.validateHostname(hostname)
        guard maxAssetsPerDeploy > 0 else {
            throw ScpError.Validation(
                msg: "maxAssetsPerDeploy must be >= 1, got \(maxAssetsPerDeploy)",
                code: "SCP-VALID-7020"
            )
        }
        guard maxAssetsPerDeploy <= Int(UInt32.max) else {
            throw ScpError.Validation(
                msg: "maxAssetsPerDeploy must be <= \(UInt32.max)",
                code: "SCP-VALID-7022"
            )
        }
        guard maxDeploySizeBytes > 0 else {
            throw ScpError.Validation(
                msg: "maxDeploySizeBytes must be >= 1, got \(maxDeploySizeBytes)",
                code: "SCP-VALID-7021"
            )
        }
        guard (1 ... 8).contains(deployRetentionCount) else {
            throw ScpError.Validation(
                msg: "deployRetentionCount must be between 1 and 8, got \(deployRetentionCount)",
                code: "SCP-VALID-7152"
            )
        }
        if let csp = cspOverride {
            try SiteConfig.validateCsp(csp)
        }
        self.hostname = hostname
        self.indexPath = indexPath
        self.maxAssetsPerDeploy = maxAssetsPerDeploy
        self.maxDeploySizeBytes = maxDeploySizeBytes
        self.deployRetentionCount = deployRetentionCount
        self.cspOverride = cspOverride
    }

    // MARK: - Hostname Validation

    /// Validates a hostname per RFC 1123.
    ///
    /// - Throws: ``ScpError/Validation(msg:code:)`` if the hostname is invalid.
    static func validateHostname(_ hostname: String) throws {
        guard !hostname.isEmpty else {
            throw ScpError.Validation(msg: "hostname must not be empty", code: "SCP-VALID-7141")
        }
        guard hostname.count <= 253 else {
            throw ScpError.Validation(
                msg: "hostname exceeds 253 characters", code: "SCP-VALID-7142"
            )
        }
        for label in hostname.split(separator: ".", omittingEmptySubsequences: false) {
            let labelStr = String(label)
            guard !labelStr.isEmpty, labelStr.count <= 63 else {
                throw ScpError.Validation(
                    msg: "invalid hostname label: '\(labelStr)'", code: "SCP-VALID-7013"
                )
            }
            guard labelStr.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") })
            else {
                throw ScpError.Validation(
                    msg: "hostname label contains invalid characters: '\(labelStr)'",
                    code: "SCP-VALID-7014"
                )
            }
            guard !labelStr.hasPrefix("-"), !labelStr.hasSuffix("-") else {
                throw ScpError.Validation(
                    msg: "hostname label starts or ends with '-': '\(labelStr)'",
                    code: "SCP-VALID-7015"
                )
            }
        }
    }

    // MARK: - CSP Validation

    /// Validates a CSP override string.
    ///
    /// Rejects `unsafe-eval`, `unsafe-inline`, `unsafe-hashes`, bare `*`,
    /// `data:`, and `blob:` as sources.
    ///
    /// - Throws: ``ScpError/Validation(msg:code:)`` if the CSP is invalid.
    static func validateCsp(_ csp: String) throws {
        let lower = csp.lowercased()
        let forbiddenKeywords = ["unsafe-eval", "unsafe-inline", "unsafe-hashes"]
        for keyword in forbiddenKeywords {
            guard !lower.contains(keyword) else {
                throw ScpError.Validation(
                    msg: "CSP must not contain '\(keyword)'", code: "SCP-VALID-7016"
                )
            }
        }
        for token in lower.split(whereSeparator: { $0.isWhitespace }) {
            let tokenStr = String(token)
            guard tokenStr != "*" else {
                throw ScpError.Validation(
                    msg: "CSP must not contain bare wildcard '*'", code: "SCP-VALID-7017"
                )
            }
            guard tokenStr != "data:" else {
                throw ScpError.Validation(
                    msg: "CSP must not contain 'data:' source", code: "SCP-VALID-7018"
                )
            }
            guard tokenStr != "blob:" else {
                throw ScpError.Validation(
                    msg: "CSP must not contain 'blob:' source", code: "SCP-VALID-7019"
                )
            }
        }
    }
}

// MARK: - Projection Parameter Validation

/// Validates an admission policy string before FFI.
///
/// Accepts both casings (`"open"`/`"Open"`, `"gated"`/`"Gated"`) because
/// the Rust bridge normalizes via `.to_lowercase()`.
///
/// - Parameter admission: The admission policy string.
/// - Throws: ``ScpError/Validation(msg:code:)`` if admission is not valid.
public func validateAdmission(_ admission: String) throws {
    let lower = admission.lowercased()
    guard lower == "open" || lower == "gated" else {
        throw ScpError.Validation(
            msg: "admission must be \"open\" or \"gated\" (case-insensitive), got \"\(admission)\"",
            code: "SCP-VALID-7023"
        )
    }
}

/// Validates a broadcast key hex string before FFI.
///
/// Must be exactly 64 hex characters (32 bytes AES-256 key).
///
/// - Parameter broadcastKeyHex: Hex-encoded 32-byte broadcast key.
/// - Throws: ``ScpError/Validation(msg:code:)`` if the string is not valid.
public func validateBroadcastKeyHex(_ broadcastKeyHex: String) throws {
    guard broadcastKeyHex.count == 64,
          broadcastKeyHex.allSatisfy({ $0.isHexDigit }) else {
        throw ScpError.Validation(
            msg: "broadcastKeyHex must be exactly 64 hex characters (32 bytes)",
            code: "SCP-VALID-7024"
        )
    }
}
