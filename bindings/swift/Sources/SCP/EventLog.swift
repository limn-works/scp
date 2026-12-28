import Foundation

// Event, Proof, and Checkpoint are defined by UniFFI in ScpBindings.swift.
//
// UniFFI Event fields: eventType, actorDid, timestamp, payloadJson (String), sequence
// UniFFI Proof fields: verified (Bool), proofType (String), detailsJson (String)
// UniFFI Checkpoint fields: contextId, senderDid, eventCount, merkleRoot (hex),
//   epoch (optional), timestamp, signature (hex)
//
// The event-log query and proof are `SCP` methods (``SCP/eventLogQuery(handle:filterJson:)``
// and ``SCP/eventLogVerify(handle:claim:)`` in Scp.swift): ADR-048 section 7
// collapses the `EventLog` namespace class to no methods. This file keeps the
// ``EventClaim`` the proof takes and the checkpoint helpers, each of which
// forwards to one `SCP` method.
//
// See ADR-011 acceptance criterion 8 in `.docs/adrs/phase-2.md`.

// MARK: - EventClaim

/// A claim about a context's event log, with the head the caller trusts.
///
/// Every field is required: the head (`treeSize` leaves, Merkle root `root`
/// as 32 bytes of lowercase hex) comes from a checkpoint or a member the
/// caller trusts, never from the prover (`07-trust-validation-and-capabilities.md`
/// §7.3.1; ADR-011 criteria 3 to 5). The same shape is Python's
/// `InclusionClaim | AbsenceClaim`, TypeScript's `EventClaim` and Kotlin's
/// `EventClaim`.
public enum EventClaim: Sendable, Equatable {
    /// The leaf at `leafIndex` is in the log at the head.
    case inclusion(leafIndex: UInt64, treeSize: UInt64, root: String)
    /// The event whose exact bytes `rmp_serde(Event)`, in the log's leaf form,
    /// are `event` (lowercase hex) is not a leaf of the log at the head.
    case absence(event: String, treeSize: UInt64, root: String)

    /// The claim's JSON, in the bridge's snake-case keys.
    func json() throws -> String {
        let object: [String: Any] = switch self {
        case let .inclusion(leafIndex, treeSize, root):
            ["type": "inclusion", "leaf_index": leafIndex, "tree_size": treeSize, "root": root]
        case let .absence(event, treeSize, root):
            ["type": "absence", "event": event, "tree_size": treeSize, "root": root]
        }
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        guard let json = String(bytes: data, encoding: .utf8) else {
            throw ScpError.Validation(msg: "event claim is not UTF-8 JSON", code: "SCP-VALID-7022")
        }
        return json
    }
}

// MARK: - Event Log Checkpoint (free function)

/// Generates a signed consistency checkpoint for equivocation detection.
///
/// Members periodically exchange signed Merkle roots. If two members have
/// different roots for the same event count, the node serving them is equivocating
/// (showing different histories to different members).
///
/// Forwards to ``SCP/eventLogCheckpoint(handle:identity:epoch:)``.
///
/// - Parameters:
///   - scp: The SDK-level ``SCP`` instance that owns ``handle``.
///   - handle: The ``ContextHandle`` for the context whose event log to
///     checkpoint.
///   - identity: The ``Identity`` generating the checkpoint (used for signing).
///   - epoch: The current MLS epoch (pass 0 for broadcast contexts).
/// - Returns: A ``Checkpoint`` containing the signed checkpoint data.
/// - Throws: ``ScpError/Context(msg:code:)`` if the context is not found.
///   ``ScpError/Identity(msg:code:)`` (`SCP-IDENT-1017`) if the identity
///   retains no signing custody (externally loaded).
///
/// ## Provenance
///
/// - ADR-011 (Event Log) acceptance criterion 8 in `.docs/adrs/phase-2.md`
/// - ADR-030 (Pruning/Checkpointing)
/// - ADR-048 (Multi-instance SCP)
public func generateEventLogCheckpoint(
    scp: SCP,
    handle: ContextHandle,
    identity: Identity,
    epoch: UInt64
) async throws -> Checkpoint {
    try await scp.eventLogCheckpoint(handle: handle, identity: identity, epoch: epoch)
}

/// Generates a signed consistency checkpoint scoped to a member DID.
///
/// Signs with the supplied ``identity``'s key material and records ``did`` as
/// the checkpoint's sender. The UniFFI bridge holds no DID-keyed identity
/// registry, so the ``Identity`` handle supplies the key material, and the
/// bridge refuses a ``did`` that is not that identity's own, so the recorded
/// sender is always the signer. Forwards to
/// ``SCP/eventLogCheckpointByDid(handle:identity:did:epoch:)``.
///
/// - Parameters:
///   - scp: The SDK-level ``SCP`` instance that owns ``handle``.
///   - handle: The ``ContextHandle`` for the context whose event log to
///     checkpoint.
///   - identity: The ``Identity`` whose key material signs the checkpoint.
///   - did: The DID recorded as the checkpoint's sender; it must be
///     ``identity``'s own DID.
///   - epoch: The current MLS epoch (pass 0 for broadcast contexts).
/// - Returns: A ``Checkpoint`` containing the signed checkpoint data.
/// - Throws: ``ScpError/Context(msg:code:)`` if the context is not found.
///   ``ScpError/Validation(msg:code:)`` (`SCP-VALID-7000`) if ``did`` is not
///   ``identity``'s DID. ``ScpError/Identity(msg:code:)`` (`SCP-IDENT-1017`)
///   if the identity retains no signing custody (externally loaded).
///
/// ## Provenance
///
/// - ADR-011 (Event Log) acceptance criterion 8 in `.docs/adrs/phase-2.md`
/// - ADR-030 (Pruning/Checkpointing)
/// - ADR-048 (Multi-instance SCP) §7 (per-SDK idiom)
public func generateEventLogCheckpointByDid(
    scp: SCP,
    handle: ContextHandle,
    identity: Identity,
    did: String,
    epoch: UInt64
) async throws -> Checkpoint {
    try await scp.eventLogCheckpointByDid(handle: handle, identity: identity, did: did, epoch: epoch)
}
