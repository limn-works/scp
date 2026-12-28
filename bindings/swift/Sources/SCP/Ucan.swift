import Foundation

// UcanToken is defined by UniFFI in ScpBindings.swift as an open class with
// methods: issuer(), audience(), expiresAt(), tokenId(), capabilities(),
// tokenData(), encoded().
//
// The UCAN operations are `SCP` methods that forward to the UniFFI `Scp`
// object (``SCP/ucanMint(handle:memberDid:capabilities:proofs:caveats:)``,
// ``SCP/ucanValidate(handle:token:capability:presentingAgentDid:proofTokens:)``,
// ``SCP/ucanRevoke(handle:token:revokerDid:)`` in Scp.swift; ADR-048 section 7).
// A capability is passed as its canonical name, such as
// ``Capability/Name/messagesWrite``.

// MARK: - UcanValidationResult

/// The verdict of validating a UCAN token, as ``SCP/validateUcanWithResult(handle:encoded:capability:presenterDid:proofTokens:)``
/// returns it instead of throwing.
///
/// `ucan_validate` returns no token, so the result carries none: the caller
/// already holds the encoded token it validated.
public nonisolated struct UcanValidationResult: Sendable {
    /// Whether the token passed all validation checks.
    public let isValid: Bool

    /// The bridge error, with its `SCP-` code, if validation failed. `nil` if valid.
    public let failureReason: String?

    /// Memberwise initializer.
    public init(isValid: Bool, failureReason: String?) {
        self.isValid = isValid
        self.failureReason = failureReason
    }
}

// MARK: - SCP UCAN convenience

public extension SCP {
    /// Convenience wrapper that catches validation errors and returns a
    /// ``UcanValidationResult`` instead of throwing.
    ///
    /// - Parameters:
    ///   - handle: The ``ContextHandle`` for the context.
    ///   - encoded: The encoded UCAN token string.
    ///   - capability: The required capability URI, such as
    ///     `scp:ctx:{context_id}/messages:write`.
    ///   - presenterDid: DID of the agent presenting the token. REQUIRED: the
    ///     bridge fails closed on an absent presenter (it will not default to
    ///     the token's own `aud`, which would make the audience check the
    ///     tautology `aud == aud` and inflate trust). Pass the DID the token
    ///     must be addressed to.
    ///   - proofTokens: Optional proof delegation chain tokens.
    /// - Returns: A ``UcanValidationResult`` indicating success or failure.
    func validateUcanWithResult(
        handle: ContextHandle,
        encoded: String,
        capability: String,
        presenterDid: String,
        proofTokens: [String]? = nil
    ) async -> UcanValidationResult {
        do {
            try await ucanValidate(
                handle: handle,
                token: encoded,
                capability: capability,
                presentingAgentDid: presenterDid,
                proofTokens: proofTokens
            )
            return UcanValidationResult(isValid: true, failureReason: nil)
        } catch {
            return UcanValidationResult(isValid: false, failureReason: "\(error)")
        }
    }
}
