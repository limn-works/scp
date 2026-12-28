/**
 * Multi-party collaborative workspace over SCP.
 *
 * Demonstrates:
 * - Identity creation and agent key binding (ADR-039)
 * - Governed context with role-based capabilities
 * - Adding participants with different roles (Admin, Moderator, Member, Observer)
 * - Shared outlet registration with capability-gated invocation
 * - Governance proposals under single-admin governance
 * - UCAN delegation for scoped authorization
 * - Trust evaluation from the event log
 * - Event log auditing with Merkle proofs
 *
 * One SCP instance hosts every participant, as a team server hosting its
 * members' agents would. The caller passes the `KeyCustodyProvider` that
 * holds every participant's keys, which is how the `"os_keystore"` custody
 * request of spec `03-identity.md` §3.2.2 reaches a host key store.
 *
 * Usage:
 *   import { runWorkspace } from "./src/index";
 *   await runWorkspace(custody, relayUrl, process.env.SCP_STORAGE_PASSPHRASE);
 */

import {
  Capabilities,
  type ContextParams,
  defineOutletDefinition,
  type KeyCustodyProvider,
  type OutletDefinition,
  OutletError,
  type OutletNamespace,
  outletQuery,
  SCP,
} from "@limn-works/scp-ts";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  addParticipant,
  changeParticipantRole,
  listMembers,
  removeParticipant,
  roleName,
  stringField,
} from "./participant";

/** The RFC 6962 Merkle tree hash of `leaves` (leaf hashes). */
function rfc6962Root(leaves: readonly Buffer[]): Buffer {
  if (leaves.length === 0) return createHash("sha256").digest();
  if (leaves.length === 1) return leaves[0] as Buffer;
  let split = 1;
  while (split * 2 < leaves.length) split *= 2;
  return createHash("sha256")
    .update(Buffer.from([0x01]))
    .update(rfc6962Root(leaves.slice(0, split)))
    .update(rfc6962Root(leaves.slice(split)))
    .digest();
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/** Capabilities forming the workspace ceiling -- the maximum grantable set. */
const WORKSPACE_CEILING: readonly string[] = [
  Capabilities.MESSAGES_READ,
  Capabilities.MESSAGES_WRITE,
  Capabilities.ROLE_ASSIGN,
  Capabilities.MEMBER_INVITE,
  Capabilities.MEMBER_REMOVE,
  Capabilities.OUTLET_REGISTER,
  Capabilities.OUTLET_QUERY_ALL,
  Capabilities.GOVERNANCE_PROPOSE,
  Capabilities.GOVERNANCE_VOTE,
];

/** Workspace lifetime before governance must extend it. */
const WORKSPACE_TTL_SECS = 86_400;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function log(section: string, message: string): void {
  console.log(`[${section}] ${message}`);
}

function divider(title: string): void {
  console.log(`\n${"=".repeat(60)}`);
  console.log(`  ${title}`);
  console.log("=".repeat(60));
}

/**
 * Register `definition`, or log the refusal code. The bridge validates the
 * definition, then refuses with `SCP-OUTLET-6036`: no outlet Commit can be
 * built until SCP-342.
 */
async function registerOrReport(
  outlets: OutletNamespace,
  definition: OutletDefinition,
): Promise<void> {
  try {
    const outletId = await outlets.register(definition);
    log("outlets", `Registered '${definition.name}' outlet: ${outletId}`);
  } catch (err) {
    if (!(err instanceof OutletError)) throw err;
    log("outlets", `Registration of '${definition.name}' refused: ${err.code}`);
  }
}

// ---------------------------------------------------------------------------
// Main workflow
// ---------------------------------------------------------------------------

export async function runWorkspace(
  custody: KeyCustodyProvider,
  relayUrl: string,
  storagePassphrase: string,
): Promise<void> {
  const scp = new SCP({
    storage: { type: "sqlite", path: "./scp-workspace", passphrase: storagePassphrase },
  });
  try {
    // =======================================================================
    // 1. Create admin identity
    // =======================================================================
    divider("1. Admin Identity");

    const created = await scp.identityCreateWithCustody(custody);
    const admin = await scp.identityAddAgentKey(created);
    log("identity", `Admin DID: ${admin.did}`);

    // Attach the relay transport before the first context: the context
    // supervisor starts on the first context and binds the transport it
    // finds then.
    await scp.configureRelayTransport(relayUrl, admin.did);
    log("identity", `Relay transport: ${relayUrl}`);

    // =======================================================================
    // 2. Create governed workspace context
    // =======================================================================
    divider("2. Workspace Context");

    const contextParams: ContextParams = {
      ceiling: [...WORKSPACE_CEILING],
      memoryScope: "full",
      governance: { model: "single_admin" },
      epochRetention: 8,
      outletRegistrationPolicy: { rules: [] },
      mode: "Encrypted",
      ceilingPolicy: "governed",
      ttlSeconds: WORKSPACE_TTL_SECS,
    };

    const ctx = await scp.contextCreate(admin, contextParams);
    log("context", `Context ID: ${ctx.contextId}`);
    log("context", `Initial members: ${await scp.contextMemberCount(ctx)}`);

    // Extend the TTL by 12 hours with an ExtendTtl governance action. An
    // extension executes once every current member has approved it, in every
    // governance model (spec 05 section 5.10.1). The admin is still the only
    // member, so the admin's proposal carries every member's approval and
    // executes in the same call. With more members it would wait for each
    // member's approval through contextGovernanceApprove on this runtime; an
    // approval from a member on another device needs the governance messages
    // the protocol has not built yet.
    const extension = await scp.contextGovernancePropose(
      ctx,
      JSON.stringify({ ExtendTtl: { additional_secs: 43_200 } }),
      admin.did,
    );
    log("context", `TTL extension: ${extension}`);

    // =======================================================================
    // 3. Register shared outlets
    // =======================================================================
    divider("3. Outlet Registration");

    // The SHA-256 of the artifact that implements both outlets: this file.
    const implementationHash = new Uint8Array(
      createHash("sha256").update(readFileSync(fileURLToPath(import.meta.url))).digest(),
    );

    // A summarization outlet available to Members and above.
    const summarizeOutlet = defineOutletDefinition({
      name: "summarize",
      description: "Summarizes the conversation history in the workspace",
      kind: "Query",
      // It reads the workspace's messages, exercises no capability through
      // the invoker's handle, and has no message catalog.
      readsContext: new Set(["messages"]),
      declaredCapabilities: [],
      messageCatalog: [],
      implementationHash,
      inputSchema: {
        type: "object",
        properties: {
          maxLength: { type: "number", description: "Maximum summary length in characters" },
          format: { type: "string", enum: ["bullet", "paragraph", "outline"] },
        },
        required: ["maxLength"],
      },
      outputSchema: {
        type: "object",
        properties: {
          summary: { type: "string" },
          messageCount: { type: "number" },
        },
        required: ["summary", "messageCount"],
      },
      operator: admin.did,
      testVectors: [
        {
          input: { maxLength: 100, format: "bullet" },
          expectedOutput: { summary: "- Test summary", messageCount: 0 },
          description: "Empty workspace returns zero-message summary",
        },
      ],
    });

    await registerOrReport(ctx.outlets, summarizeOutlet);

    // A code-review outlet.
    const reviewOutlet = defineOutletDefinition({
      name: "code-review",
      description: "Performs automated code review on submitted patches",
      kind: "Query",
      readsContext: new Set(),
      declaredCapabilities: [],
      messageCatalog: [],
      implementationHash,
      inputSchema: {
        type: "object",
        properties: {
          diff: { type: "string", description: "Unified diff to review" },
          language: { type: "string", description: "Programming language" },
        },
        required: ["diff"],
      },
      outputSchema: {
        type: "object",
        properties: {
          findings: {
            type: "array",
            items: {
              type: "object",
              properties: {
                severity: { type: "string" },
                message: { type: "string" },
                line: { type: "number" },
              },
            },
          },
          approved: { type: "boolean" },
        },
        required: ["findings", "approved"],
      },
      operator: admin.did,
    });

    await registerOrReport(ctx.outlets, reviewOutlet);

    // =======================================================================
    // 4. Add participants with different roles
    // =======================================================================
    divider("4. Participant Management");

    const moderator = await addParticipant(scp, ctx, custody, "Moderator", admin);
    log("members", `Moderator joined: ${moderator.identity.did}`);

    const member = await addParticipant(scp, ctx, custody, "Member", admin);
    log("members", `Member joined: ${member.identity.did}`);

    const observer = await addParticipant(scp, ctx, custody, "Observer", admin);
    log("members", `Observer joined: ${observer.identity.did}`);

    const members = await listMembers(scp, ctx);
    log("members", `Total members: ${members.length}`);
    for (const m of members) {
      log("members", `  ${m.did} -> ${roleName(m.role)}`);
    }

    // =======================================================================
    // 5. Capability-based authorization
    // =======================================================================
    divider("5. Capability-Based Authorization");

    // Delegate a subset of the moderator's capabilities to the member.
    const delegated = await scp.ucanDelegate(
      ctx,
      moderator.identity.did,
      member.identity.did,
      moderator.token,
      [Capabilities.MESSAGES_READ, Capabilities.MESSAGES_WRITE],
    );
    log("ucan", `Delegated token from moderator to member: ${stringField(delegated, "id")}`);

    // For each summarize outlet the workspace holds: mint the member a token
    // scoped to that one outlet, validate it, and invoke the outlet as the
    // member. Awaiting the handle drains the stream to its aggregated result.
    for (const outlet of await ctx.outlets.list()) {
      if (outlet.name !== "summarize") continue;
      const summarizeCapability = outletQuery(outlet.outletId);
      const memberOutletToken = stringField(
        await scp.ucanMint(ctx, member.identity.did, [summarizeCapability]),
        "encoded",
      );
      await scp.ucanValidate(ctx, memberOutletToken, summarizeCapability, member.identity.did);
      log("ucan", "Minted and validated the member's summarize token");

      const summary = await ctx.outlets.invoke(
        outlet.outletId,
        JSON.stringify({ maxLength: 200, format: "paragraph" }),
        { ucanToken: memberOutletToken, callerDid: member.identity.did },
      );
      log("outlets", `Outlet output: ${JSON.stringify(summary.value)}`);
    }

    // =======================================================================
    // 6. Messaging
    // =======================================================================
    divider("6. Messaging");

    const encoder = new TextEncoder();
    await scp.contextSend(ctx, admin.did, encoder.encode("Welcome to the collaborative workspace!"));
    log("messages", "Admin sent welcome message");

    await scp.contextSend(
      ctx,
      moderator.identity.did,
      encoder.encode("Moderator checking in. Ready to review."),
    );
    log("messages", "Moderator sent message");

    // =======================================================================
    // 7. Governance
    // =======================================================================
    divider("7. Governance");

    // Under single_admin governance, the admin's proposals execute at once.
    const promoted = await changeParticipantRole(scp, ctx, admin, member, "Moderator");
    log("governance", `Promoted ${promoted.identity.did} to ${promoted.role}`);

    const updatedRole = await scp.contextMemberRole(ctx, promoted.identity.did);
    log("governance", `Verified role: ${roleName(updatedRole)}`);

    // List all proposals.
    const proposals = await scp.contextGovernanceListProposals(ctx);
    log("governance", `All proposals: ${proposals}`);

    // =======================================================================
    // 8. Trust evaluation
    // =======================================================================
    divider("8. Trust Evaluation");

    const trust = await scp.evaluateTrust(ctx, moderator.identity.did);
    log("trust", "Trust evaluation for moderator:");
    log("trust", `  Subject: ${trust.subjectDid}`);
    log("trust", `  Context: ${trust.contextId}`);
    log("trust", `  Governance actions by: ${trust.behavioralRecord.governanceActionsBy}`);
    log("trust", `  Outlet invocations: ${trust.behavioralRecord.outletInvocationCount}`);
    log("trust", `  Attestations: ${trust.attestations.length}`);

    // =======================================================================
    // 9. Event log audit
    // =======================================================================
    divider("9. Event Log Audit");

    const events = await scp.eventLogQuery(ctx);
    log("events", `Total events: ${events.length}`);

    const checkpoint = await scp.eventLogCheckpoint(ctx, admin, 0);
    log("events", `Checkpoint root: ${stringField(checkpoint, "merkleRoot")}`);

    if (events.length > 0) {
      // A proof is checked against a head the caller trusts (spec 07
      // §7.3.1). This template has no such head: the event count and the
      // root below are computed from the events the same node returned, so
      // the check proves the node's answers agree with each other and
      // nothing about a dishonest node. SCP-334 carries the event-log head
      // in the Welcome, which gives a member a head from outside the prover;
      // until it lands, take the head from a checkpoint another member
      // signed.
      const leaves = (events as { payloadJson: string }[]).map((e) =>
        Buffer.from(String((JSON.parse(e.payloadJson) as { hash: string }).hash), "hex"),
      );
      const proof = await scp.eventLogVerify(ctx, {
        type: "inclusion",
        leafIndex: 0,
        treeSize: leaves.length,
        root: rfc6962Root(leaves).toString("hex"),
      });
      log("events", `First event inclusion proof: ${JSON.stringify(proof)}`);
    }

    // =======================================================================
    // 10. Cleanup
    // =======================================================================
    divider("10. Cleanup");

    await removeParticipant(scp, ctx, admin, observer, "Workspace complete");
    log("cleanup", `Removed observer: ${observer.identity.did}`);
    log("cleanup", `Final member count: ${await scp.contextMemberCount(ctx)}`);

    // Close the context (terminates for all members).
    await scp.contextClose(ctx, admin.did);
    log("cleanup", "Workspace context closed");

    console.log("\nCollaborative workspace demo complete.");
  } finally {
    await scp.shutdown();
  }
}
