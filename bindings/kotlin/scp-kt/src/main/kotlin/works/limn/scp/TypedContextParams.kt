// TypedContextParams.kt — The typed construction path for the UniFFI
// `ContextParams` record (ADR-058, spec 07 §7.3.4.4, ADR-017).
//
// The UniFFI record carries consequence rules and capability requirements as
// JSON strings. This class carries them as the
// SDK's typed values and encodes them itself, as the Swift SDK's
// `ContextParams` convenience initializer in `ConsequenceRule.swift` does.

package works.limn.scp

import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.NodeList
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.PseudonymRotationPolicy

/**
 * Context creation parameters with typed consequence rules and capability
 * requirements; pass it to [SCP.contextCreate].
 *
 * Every other field means what the [ContextParams] field of the same name
 * means. `ceiling` is forwarded as written: an empty list makes the create
 * fail with `SCP-VALID-7005` (construction.md M2), and no default ceiling
 * replaces it.
 *
 * @property epochRetention How many epochs the context keeps (spec 05
 *   §5.16.2 item 11); `0u` makes the create fail with `SCP-VALID-7000`.
 * @property outletRegistrationPolicy Which outlet changes need a vote (spec 05
 *   §5.4); required, with no default.
 * @property consequenceRules The context's consequence rules; `null` sets
 *   none.
 * @property allowAutomaticAccessRevocation Whether a consequence rule may
 *   name [EnforcementSeverity.RevokeAccess] (spec 05 §5.12.3.5).
 * @property capabilityRequirements The admission requirements the context's
 *   governance holds (spec 07 §7.3.4.4); `null` sets none.
 * @property pseudonymRotation The context's pseudonym rotation policy;
 *   `null` sets none.
 * @property nodeList The genesis member `node_list` (spec 05 §5.12.3.5),
 *   forwarded as written; `null` founds a context whose member is `null`. A
 *   list that breaks a rule of spec 09 §9.6.3 makes the create fail with the
 *   rule's code, `SCP-VALID-7160` to `SCP-VALID-7169`.
 */
data class TypedContextParams(
    val mode: ContextMode,
    val ceiling: List<String>,
    val ceilingPolicy: CeilingPolicy,
    val governance: GovernancePolicy,
    val epochRetention: UInt,
    val outletRegistrationPolicy: OutletRegistrationPolicy,
    val memoryScope: MemoryScope,
    val ttlSeconds: ULong,
    val promotable: Boolean,
    val minProtocolVersion: UShort = 0u,
    val maxChainDepth: UByte? = null,
    val maxNestingDepth: UInt? = null,
    val sessionCap: UInt? = null,
    val economicPolicy: String? = null,
    val consequenceRules: List<ConsequenceRule>?,
    val allowAutomaticAccessRevocation: Boolean,
    val capabilityRequirements: List<CapabilityRequirement>? = null,
    val pseudonymRotation: PseudonymRotationPolicy? = null,
    val nodeList: NodeList? = null,
) {
    /** The UniFFI record, with each typed value encoded to its JSON wire form. */
    internal fun toContextParams(): ContextParams =
        ContextParams(
            mode = mode,
            ceiling = ceiling,
            ceilingPolicy = ceilingPolicy,
            governance = governance,
            epochRetention = epochRetention,
            outletRegistrationPolicy = outletRegistrationPolicy,
            memoryScope = memoryScope,
            ttlSeconds = ttlSeconds,
            promotable = promotable,
            minProtocolVersion = minProtocolVersion,
            maxChainDepth = maxChainDepth,
            maxNestingDepth = maxNestingDepth,
            sessionCap = sessionCap,
            economicPolicy = economicPolicy,
            consequenceRulesJson = consequenceRules?.let { encodeConsequenceRulesJson(it) },
            allowAutomaticAccessRevocation = allowAutomaticAccessRevocation,
            capabilityRequirementsJson = capabilityRequirements?.let { encodeCapabilityRequirementsJson(it) },
            pseudonymRotation = pseudonymRotation,
            nodeList = nodeList,
        )
}
