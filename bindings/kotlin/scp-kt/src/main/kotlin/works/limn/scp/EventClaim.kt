// EventClaim.kt — the typed claim `SCP.eventLogVerify` proves and verifies.
//
// Provenance: 07-trust-validation-and-capabilities.md §7.3.1 (inclusion and
// absence proofs at a caller-supplied head); ADR-011 criteria 3 to 5. The
// same shape is Python's `InclusionClaim | AbsenceClaim`, TypeScript's
// `EventClaim` and Swift's `EventClaim`.

package works.limn.scp

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * A claim about a context's event log, with the head the caller trusts.
 *
 * Every field is required: the head ([treeSize] leaves, Merkle root [root]
 * as 32 bytes of lowercase hex) comes from a checkpoint or a member the
 * caller trusts, never from the prover.
 */
sealed interface EventClaim {
    /** The head's leaf count. */
    val treeSize: ULong

    /** The head's Merkle root, 32 bytes of lowercase hex. */
    val root: String

    /** The leaf at [leafIndex] is in the log at the head. */
    data class Inclusion(
        val leafIndex: ULong,
        override val treeSize: ULong,
        override val root: String,
    ) : EventClaim

    /**
     * The event whose exact bytes `rmp_serde(Event)`, in the log's leaf
     * form, are [event] (lowercase hex) is not a leaf of the log at the head.
     */
    data class Absence(
        val event: String,
        override val treeSize: ULong,
        override val root: String,
    ) : EventClaim
}

/** The claim's JSON, in the bridge's snake-case keys. */
internal fun EventClaim.toJson(): String {
    val claim = this
    return buildJsonObject {
        when (claim) {
            is EventClaim.Inclusion -> {
                put("type", "inclusion")
                put("leaf_index", claim.leafIndex.toString().toBigInteger())
            }

            is EventClaim.Absence -> {
                put("type", "absence")
                put("event", claim.event)
            }
        }
        put("tree_size", claim.treeSize.toString().toBigInteger())
        put("root", claim.root)
    }.toString()
}
