// ChildProposal.kt — The opaque child_params and the response a child
// proposal returns (spec 05 §5.13.3, `.docs/standards/sdk-common.md` §Child
// context proposals).
//
// A child is proposed through the bridge's own `uniffi.scp.ChildContextProposal`
// and `uniffi.scp.ChildContextOperator` records, which [SCP.governanceProposeChild]
// takes as they are: the bridge lowers their `params` with the function that
// lowers [SCP.contextCreate]'s, so a field `ContextParams` gains reaches a child
// with no SDK edit.

package works.limn.scp

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import uniffi.scp.ScpException

/** The text every printed form of a key-bearing value shows. */
private const val REDACTED = "<redacted>"

/**
 * A child's `child_params` (spec 05 §5.13.3), opaque: only a child proposal's
 * response produces one, and [SCP.governanceCoProposeChild] takes it.
 *
 * The bytes hold the child's `context_metadata_key`, so [toString] is
 * redacted; read the lowercase hexadecimal through [hex] only to hand it to
 * another parent's proposer (§5.13.3 step 1). A `matchHash` string is not a
 * `ChildParams`, so passing one where a co-propose wants it does not compile.
 *
 * @property hex The `child_params` bytes in lowercase hexadecimal; they hold a
 *   key.
 */
class ChildParams internal constructor(
    val hex: String,
) {
    override fun equals(other: Any?): Boolean = other is ChildParams && other.hex == hex

    override fun hashCode(): Int = hex.hashCode()

    /** Redacted: the bytes hold a key. */
    override fun toString(): String = "ChildParams($REDACTED)"
}

/**
 * What a child proposal returned: its identifier, the `child_params` and the
 * `match_hash` the core derived from them (spec 05 §5.9.1 item 7).
 *
 * @property proposalId The proposal's identifier, lowercase hexadecimal.
 * @property childParams The child's `child_params`. It holds the child's
 *   `context_metadata_key`: hand it only to another parent's proposer, which
 *   passes it to [SCP.governanceCoProposeChild] (spec 05 §5.13.3 step 1).
 * @property matchHash The `match_hash` of [childParams], 64 lowercase
 *   hexadecimal characters.
 * @property response The bridge's JSON response without `child_params`, after
 *   [checkProposalResponse] checked it, so no printed form of the response
 *   carries the key.
 */
class ChildProposalResponse internal constructor(
    val proposalId: String,
    val childParams: ChildParams,
    val matchHash: String,
    val response: String,
) {
    /** Names the proposal and its `match_hash`, never the key-bearing bytes. */
    override fun toString(): String = "ChildProposalResponse($proposalId, $childParams, matchHash=$matchHash)"
}

private val LOWER_HEX = Regex("(?:[0-9a-f]{2})+")

private const val MATCH_HASH_HEX_LENGTH = 64

private fun unreadableChildResponse(why: String): ScpException =
    ScpException.Context(
        msg = "child proposal response $why",
        code = UNKNOWN_GOVERNANCE_OUTCOME_CODE,
    )

/**
 * Reads a child proposal's response: takes `child_params` out of it, checks
 * the rest as [checkProposalResponse] does, and reads `proposal_id`,
 * `child_params` and `match_hash`. Only the two child calls of [SCP] call it,
 * so only a child proposal's response produces a [ChildParams]; no error it
 * throws carries the `child_params` bytes.
 *
 * @throws ScpException.Context with code `SCP-GOV-11040` when [raw] is not a
 *   JSON object, [checkProposalResponse] refuses it, or `proposal_id`,
 *   `child_params` or `match_hash` is absent or not lowercase hexadecimal, or
 *   `match_hash` is not 32 bytes.
 */
internal fun checkChildProposalResponse(raw: String): ChildProposalResponse {
    val body =
        try {
            Json.parseToJsonElement(raw) as? JsonObject
        } catch (_: SerializationException) {
            null
        } ?: throw unreadableChildResponse("is not a JSON object")
    val rest = JsonObject(body - "child_params")
    val response = rest.toString()
    checkProposalResponse(response)

    fun hexMember(
        name: String,
        value: JsonElement?,
    ): String =
        (value as? JsonPrimitive)
            ?.takeIf { it.isString && LOWER_HEX.matches(it.content) }
            ?.content
            ?: throw unreadableChildResponse("carries no lowercase hexadecimal $name")

    val proposalId = hexMember("proposal_id", rest["proposal_id"])
    val childParams = ChildParams(hexMember("child_params", body["child_params"]))
    val matchHash = hexMember("match_hash", rest["match_hash"])
    if (matchHash.length != MATCH_HASH_HEX_LENGTH) {
        throw unreadableChildResponse("carries a match_hash that is not 32 bytes")
    }
    return ChildProposalResponse(proposalId, childParams, matchHash, response)
}
