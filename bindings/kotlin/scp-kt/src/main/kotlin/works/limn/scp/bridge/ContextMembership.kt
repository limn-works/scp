// ContextMembership.kt — one identity's membership of one context on a CoroutineBridge, and the
// broadcast publishes that sign as it (story SCP-294).
//
// A Swift `Context` holds the identity it was created or joined with, and its publish methods
// sign as that identity when the caller names none. The Kotlin SDK addresses a context by a
// raw handle that several identities on one bridge can share, so ContextBridge.join returns
// this pair, and a publish through it signs as its identity whichever other identities hold the
// handle.
//
// Provenance: SCP-294, ADR-028 (Kotlin SDK)

package works.limn.scp.bridge

import works.limn.scp.AssetEntry
import works.limn.scp.BatchPublishResult
import works.limn.scp.PublishResult

/**
 * One identity's membership of one context on a [CoroutineBridge]: the pair a
 * [ContextBridge.join] returns.
 *
 * @property contextHandle Handle from context create.
 * @property identityHandle Handle of the identity that joined.
 */
data class ContextMembership(
    val contextHandle: Long,
    val identityHandle: Long,
)

/**
 * Publish a message to a broadcast context, signed as [membership]'s identity.
 *
 * @param membership The membership [ContextBridge.join] returned.
 * @param payload Raw message bytes.
 */
suspend fun BroadcastBridgeOps.publish(
    membership: ContextMembership,
    payload: ByteArray,
): Unit = publish(membership.contextHandle, membership.identityHandle, payload)

/**
 * Publish a single asset to a broadcast context, signed as [membership]'s identity.
 *
 * @param membership The membership [ContextBridge.join] returned.
 * @param asset The asset to publish (path, content type, body).
 * @param deployId Optional deploy ID to group assets into atomic deploys.
 */
suspend fun BroadcastBridgeOps.publishAsset(
    membership: ContextMembership,
    asset: AssetEntry,
    deployId: String? = null,
): PublishResult = publishAsset(membership.contextHandle, membership.identityHandle, asset, deployId)

/**
 * Publish multiple assets to a broadcast context, signed as [membership]'s identity.
 *
 * @param membership The membership [ContextBridge.join] returned.
 * @param assets The assets to publish.
 * @param deployId Optional deploy ID to group assets into atomic deploys.
 */
suspend fun BroadcastBridgeOps.publishAssets(
    membership: ContextMembership,
    assets: List<AssetEntry>,
    deployId: String? = null,
): BatchPublishResult = publishAssets(membership.contextHandle, membership.identityHandle, assets, deployId)
