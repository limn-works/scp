// ChildProposal.kt — The child context record a parent proposes (spec 05
// §5.13.3), the parameter form the SDK writes for it, and the response it
// reads back (`.docs/standards/sdk-common.md` §Child context proposals).

package works.limn.scp

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.OutletApproval
import uniffi.scp.OutletChange
import uniffi.scp.OutletField
import uniffi.scp.OutletKind
import uniffi.scp.OutletReadArea
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.OutletRegistrationRule
import uniffi.scp.ScpException
import java.math.BigInteger

/**
 * One founding operator of a child context and its role (spec 05 §5.13.3).
 *
 * @property operator The operator's `scp:` identifier in its 56-byte text form
 *   (spec 03 §3.1).
 * @property role The role the operator holds in the child.
 */
data class ChildOperator(
    val operator: String,
    val role: String,
)

/**
 * A child context a parent proposes to create (spec 05 §5.13.3), the record
 * [SCP.governanceProposeChild] takes.
 *
 * The core builds the child's `child_params` from these fields and draws the
 * child's `context_metadata_key` itself, as a root creation does, so no field
 * carries a key. Each parent in [parents] takes the one configuration spec 05
 * §5.12.3.5 admits at creation. Operators may come in any order: the core
 * sorts them by identifier bytes, each with its role, and refuses a repeated
 * identifier.
 *
 * @property params The child's parameters, as [SCP.contextCreate] takes them.
 * @property creator The child's creator, an `scp:` identifier.
 * @property operatorThreshold How many operators must sign for the child.
 * @property operators The child's founding operators.
 * @property leafOperator The operator that signs the child's first leaf, an
 *   `scp:` identifier.
 * @property parents The context identifier of every parent, the proposing
 *   context among them.
 */
data class ChildContextProposal(
    val params: ContextParams,
    val creator: String,
    val operatorThreshold: UInt,
    val operators: List<ChildOperator>,
    val leafOperator: String,
    val parents: List<String>,
)

/**
 * What a child proposal returned: the checked propose response and the
 * `child_params` and `match_hash` it carries.
 *
 * @property proposalId The proposal's identifier, lowercase hexadecimal.
 * @property childParams The child's `child_params`, lowercase hexadecimal. It
 *   holds the child's `context_metadata_key`: hand it only to another
 *   parent's proposer, which passes it to [SCP.governanceCoProposeChild]
 *   (spec 05 §5.13.3 step 1).
 * @property matchHash The `match_hash` of [childParams], 64 lowercase
 *   hexadecimal characters.
 * @property response The bridge's JSON response after [checkProposalResponse]
 *   checked it.
 */
class ChildProposalResponse internal constructor(
    val proposalId: String,
    val childParams: String,
    val matchHash: String,
    val response: String,
) {
    /** Names the proposal and its `match_hash`, never the key-bearing bytes. */
    override fun toString(): String = "ChildProposalResponse(proposalId=$proposalId, matchHash=$matchHash)"
}

private val LOWER_HEX = Regex("(?:[0-9a-f]{2})+")

private const val MATCH_HASH_HEX_LENGTH = 64

private fun unreadableChildResponse(why: String): ScpException =
    ScpException.Context(
        msg = "child proposal response $why",
        code = UNKNOWN_GOVERNANCE_OUTCOME_CODE,
    )

/**
 * Checks a child proposal's response as [checkProposalResponse] does and reads
 * its `proposal_id`, `child_params` and `match_hash`.
 *
 * @throws ScpException.Context with code `SCP-GOV-11040` when
 *   [checkProposalResponse] refuses [raw], or when `proposal_id`,
 *   `child_params` or `match_hash` is absent or not lowercase hexadecimal, or
 *   `match_hash` is not 32 bytes.
 */
fun checkChildProposalResponse(raw: String): ChildProposalResponse {
    checkProposalResponse(raw)
    val body =
        try {
            Json.parseToJsonElement(raw) as? JsonObject
        } catch (_: SerializationException) {
            null
        } ?: throw unreadableChildResponse("is not a JSON object")

    fun hexMember(name: String): String =
        (body[name] as? JsonPrimitive)
            ?.takeIf { it.isString && LOWER_HEX.matches(it.content) }
            ?.content
            ?: throw unreadableChildResponse("carries no lowercase hexadecimal $name")

    val proposalId = hexMember("proposal_id")
    val childParams = hexMember("child_params")
    val matchHash = hexMember("match_hash")
    if (matchHash.length != MATCH_HASH_HEX_LENGTH) {
        throw unreadableChildResponse("carries a match_hash that is not 32 bytes")
    }
    return ChildProposalResponse(proposalId, childParams, matchHash, raw)
}

/**
 * The parameter form of [proposal], the JSON every bridge's propose reads: the
 * outer members in snake_case and `params` under the member names the
 * TypeScript `ContextParams` declares.
 */
internal fun encodeChildProposal(proposal: ChildContextProposal): String =
    buildJsonObject {
        putJsonObject("CreateChildContext") {
            put("params", contextParamsWire(proposal.params))
            put("creator", proposal.creator)
            put("operator_threshold", proposal.operatorThreshold.toLong())
            putJsonArray("operators") {
                proposal.operators.forEach { entry ->
                    add(
                        buildJsonObject {
                            put("operator", entry.operator)
                            put("role", entry.role)
                        },
                    )
                }
            }
            put("leaf_operator", proposal.leafOperator)
            putJsonArray("parents") { proposal.parents.forEach { add(JsonPrimitive(it)) } }
        }
    }.toString()

/**
 * The co-parent form of [childParams], the bytes another parent's proposer
 * handed over (spec 05 §5.13.3 step 1).
 */
internal fun encodeCoParentChild(childParams: String): String =
    buildJsonObject {
        putJsonObject("CreateChildContext") { put("child_params", childParams) }
    }.toString()

/** An unsigned 64-bit value as an exact JSON number. */
private fun u64(value: ULong): JsonPrimitive = JsonPrimitive(BigInteger(value.toString()))

private const val PROTOCOL_VERSION_SHIFT = 8
private const val PROTOCOL_VERSION_MINOR_MASK = 0xFF

/**
 * [params] under the member names the TypeScript `ContextParams` declares,
 * each value in the form the bridge's context parameters parse reads. A field
 * whose value means "none" (`ttlSeconds` 0, `minProtocolVersion` 0, a `null`
 * optional) is omitted, as `bridge_params_to_core` reads it.
 */
internal fun contextParamsWire(params: ContextParams): JsonObject =
    buildJsonObject {
        put("mode", if (params.mode == ContextMode.BROADCAST) "Broadcast" else "Encrypted")
        put("ceiling", buildJsonArray { params.ceiling.forEach { add(JsonPrimitive(it)) } })
        put("ceilingPolicy", if (params.ceilingPolicy == CeilingPolicy.GOVERNED) "governed" else "immutable")
        put("governance", governanceWire(params.governance))
        put("epochRetention", params.epochRetention.toLong())
        put("outletRegistrationPolicy", outletRegistrationPolicyWire(params.outletRegistrationPolicy))
        put("memoryScope", memoryScopeWire(params.memoryScope))
        put("promotionPolicy", if (params.promotable) "promotable" else "no_promotion")
        put("allowAutomaticAccessRevocation", params.allowAutomaticAccessRevocation)
        if (params.ttlSeconds > 0uL) put("ttlSeconds", u64(params.ttlSeconds))
        val version = params.minProtocolVersion.toInt()
        if (version != 0) {
            putJsonArray("minProtocolVersion") {
                add(JsonPrimitive(version shr PROTOCOL_VERSION_SHIFT))
                add(JsonPrimitive(version and PROTOCOL_VERSION_MINOR_MASK))
            }
        }
        params.maxChainDepth?.let { put("maxChainDepth", it.toInt()) }
        params.maxNestingDepth?.let { put("maxNestingDepth", it.toLong()) }
        params.sessionCap?.let { put("sessionCap", it.toLong()) }
        params.economicPolicy?.let { put("economicPolicy", it) }
        params.consequenceRulesJson?.let { put("consequenceRules", it) }
        params.capabilityRequirementsJson?.let { put("capabilityRequirements", it) }
        params.pseudonymRotation?.let { rotation ->
            putJsonObject("pseudonymRotation") {
                rotation.intervalSecs?.let { put("intervalSecs", u64(it)) }
                put("onMembershipChange", rotation.onMembershipChange)
            }
        }
    }

private fun memoryScopeWire(scope: MemoryScope): String =
    when (scope) {
        MemoryScope.EPHEMERAL -> "ephemeral"
        MemoryScope.SUMMARY -> "summary"
        MemoryScope.FULL -> "full"
    }

private fun governanceWire(policy: GovernancePolicy): JsonObject =
    buildJsonObject {
        when (policy) {
            is GovernancePolicy.SingleAdmin -> put("model", "single_admin")
            is GovernancePolicy.Threshold -> {
                put("model", "threshold")
                put("signers", buildJsonArray { policy.signers.forEach { add(JsonPrimitive(it)) } })
                put("threshold", policy.threshold.toLong())
                put("votingWindowSecs", u64(policy.votingWindowSecs))
            }
            is GovernancePolicy.Majority -> {
                put("model", "majority")
                put("votingWindowSecs", u64(policy.votingWindowSecs))
                put("minParticipationBps", policy.minParticipationBps.toLong())
            }
            is GovernancePolicy.Unanimity -> {
                put("model", "unanimity")
                put("votingWindowSecs", u64(policy.votingWindowSecs))
            }
        }
    }

/**
 * The policy's wire form `{"rules": [...]}` (spec 05 §5.4), as the UniFFI
 * bridge's `OutletRegistrationPolicy::to_wire` writes it.
 */
internal fun outletRegistrationPolicyWire(policy: OutletRegistrationPolicy): JsonObject =
    buildJsonObject {
        putJsonArray("rules") { policy.rules.forEach { add(outletRegistrationRuleWire(it)) } }
    }

private fun outletRegistrationRuleWire(rule: OutletRegistrationRule): JsonObject =
    buildJsonObject {
        putJsonArray("changes") { rule.changes.forEach { add(JsonPrimitive(outletChangeName(it))) } }
        putJsonArray("updated_fields") { rule.updatedFields.forEach { add(JsonPrimitive(outletFieldName(it))) } }
        putJsonArray("kinds") {
            rule.kinds.forEach { add(JsonPrimitive(if (it == OutletKind.ACTION) "Action" else "Query")) }
        }
        put("reads_any", rule.readsAny.fold(0) { bits, area -> bits or outletReadAreaBit(area) })
        put("capabilities_any", buildJsonArray { rule.capabilitiesAny.forEach { add(JsonPrimitive(it)) } })
        put(
            "price_above",
            rule.priceAbove?.let { floor ->
                buildJsonObject {
                    put("currency", floor.currency)
                    put("amount", floor.amount.toString())
                }
            } ?: JsonNull,
        )
        put("payee_differs", rule.payeeDiffers)
        put("dynamic_price", rule.dynamicPrice)
        put(
            "operator_not_in",
            rule.operatorNotIn?.let { names -> buildJsonArray { names.forEach { add(JsonPrimitive(it)) } } }
                ?: JsonNull,
        )
        put("requires", outletApprovalWire(rule.requires))
    }

private fun outletApprovalWire(approval: OutletApproval): JsonElement =
    when (approval) {
        is OutletApproval.Vote -> JsonPrimitive("Vote")
        is OutletApproval.Role ->
            buildJsonObject {
                put("Role", buildJsonArray { approval.roles.forEach { add(JsonPrimitive(it)) } })
            }
    }

private fun outletChangeName(change: OutletChange): String =
    when (change) {
        OutletChange.ADD -> "Add"
        OutletChange.UPDATE -> "Update"
        OutletChange.REMOVE -> "Remove"
    }

private fun outletReadAreaBit(area: OutletReadArea): Int =
    when (area) {
        OutletReadArea.MESSAGES -> 0x01
        OutletReadArea.EVENT_LOG -> 0x02
        OutletReadArea.MEMBERSHIP -> 0x04
        OutletReadArea.OUTLET_REGISTRY -> 0x08
    }

/**
 * The Rust variant name of [field], the name the UniFFI bridge's `to_wire`
 * writes (`format!("{f:?}")`).
 */
internal fun outletFieldName(field: OutletField): String =
    when (field) {
        OutletField.KIND -> "Kind"
        OutletField.READS_CONTEXT -> "ReadsContext"
        OutletField.DECLARED_CAPABILITIES -> "DeclaredCapabilities"
        OutletField.NAME -> "Name"
        OutletField.DESCRIPTION -> "Description"
        OutletField.OPERATOR -> "Operator"
        OutletField.SCHEMA -> "Schema"
        OutletField.IMPLEMENTATION -> "Implementation"
        OutletField.TEST_VECTORS -> "TestVectors"
        OutletField.COST -> "Cost"
        OutletField.CATALOG -> "Catalog"
    }
